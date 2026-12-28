"""Charter parsing tests - valid shapes and every rejection path."""

import json

import pytest

from meterfuse.charter import (CharterError, parse_charter)

MINIMAL = {
    "version": 1,
    "rules": [{"id": "r1", "tools": ["web.*"], "max_calls": 10}],
}


def charter_bytes(raw) -> bytes:
    if isinstance(raw, (dict, list)):
        return json.dumps(raw).encode("utf-8")
    if isinstance(raw, str):
        return raw.encode("utf-8")
    return raw


def test_minimal_charter_parses():
    charter = parse_charter(charter_bytes(MINIMAL))
    assert charter.max_wall_seconds is None
    assert charter.default_scope == "day"
    assert charter.default_receipt_ttl == 300
    assert len(charter.rules) == 1
    assert charter.rules[0].scope == "day"


def test_full_charter_parses():
    raw = {
        "version": 1,
        "defaults": {"scope": "run", "receipt_ttl_seconds": 60},
        "max_wall_seconds": 900,
        "rules": [
            {"id": "a", "tools": ["web.search"], "max_calls": 5,
             "max_tokens": 1000, "max_cost": 1.5},
            {"id": "b", "tools": ["fs.write*", "shell.exec"], "max_calls": 3,
             "window_seconds": 120, "scope": "day"},
        ],
    }
    charter = parse_charter(charter_bytes(raw))
    assert charter.max_wall_seconds == 900
    assert charter.default_receipt_ttl == 60
    assert charter.rules[0].max_cost == 1.5
    assert charter.rules[1].window_seconds == 120
    assert charter.rules_for("fs.write-anything")[0].id == "b"


def test_rules_for_matches_glob():
    charter = parse_charter(charter_bytes(MINIMAL))
    assert charter.rules_for("web.search")
    assert charter.rules_for("WEb.search") == []          # case sensitive
    assert charter.rules_for("web/") == []
    assert charter.rules_for("other") == []


def test_missing_version_rejected():
    raw = {"rules": MINIMAL["rules"]}
    with pytest.raises(CharterError, match="version"):
        parse_charter(charter_bytes(raw))


def test_wrong_version_rejected():
    raw = {"version": 2, "rules": MINIMAL["rules"]}
    with pytest.raises(CharterError, match="version"):
        parse_charter(charter_bytes(raw))


def test_unknown_top_key_rejected():
    raw = dict(MINIMAL, sneaky=1)
    with pytest.raises(CharterError, match="unknown"):
        parse_charter(charter_bytes(raw))


def test_unknown_rule_key_rejected():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": 1, "zzz": 0}]}
    with pytest.raises(CharterError, match="unknown"):
        parse_charter(charter_bytes(raw))


def test_unknown_defaults_key_rejected():
    raw = {"version": 1, "defaults": {"nope": 1}, "rules": MINIMAL["rules"]}
    with pytest.raises(CharterError, match="unknown"):
        parse_charter(charter_bytes(raw))


def test_duplicate_json_key_rejected():
    raw = b'{"version":1,"version":1,"rules":[]}'
    with pytest.raises(CharterError, match="duplicate"):
        parse_charter(raw)


def test_duplicate_rule_id_rejected():
    raw = {"version": 1, "rules": [
        {"id": "same", "tools": ["a"], "max_calls": 1},
        {"id": "same", "tools": ["b"], "max_calls": 1}]}
    with pytest.raises(CharterError, match="duplicate rule id"):
        parse_charter(charter_bytes(raw))


def test_nan_rejected():
    raw = b'{"version":1,"rules":[{"id":"r","tools":["x"],"max_calls":NaN}]}'
    with pytest.raises(CharterError, match="literal"):
        parse_charter(raw)


def test_infinity_rejected():
    raw = b'{"version":1,"rules":[{"id":"r","tools":["x"],"max_cost":Infinity}]}'
    with pytest.raises(CharterError, match="literal"):
        parse_charter(raw)


def test_negative_budget_rejected():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": -1}]}
    with pytest.raises(CharterError, match="range"):
        parse_charter(charter_bytes(raw))


def test_boolean_budget_rejected():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": True}]}
    with pytest.raises(CharterError):
        parse_charter(charter_bytes(raw))


def test_string_budget_rejected():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": "ten"}]}
    with pytest.raises(CharterError):
        parse_charter(charter_bytes(raw))


def test_float_max_calls_rejected():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": 2.5}]}
    with pytest.raises(CharterError, match="integer"):
        parse_charter(charter_bytes(raw))


def test_too_many_rules_rejected():
    rules = [{"id": f"r{i}", "tools": ["x"], "max_calls": 1} for i in range(65)]
    with pytest.raises(CharterError, match="too many rules"):
        parse_charter(charter_bytes({"version": 1, "rules": rules}))


def test_max_64_rules_accepted():
    rules = [{"id": f"r{i}", "tools": ["x"], "max_calls": 1} for i in range(64)]
    charter = parse_charter(charter_bytes({"version": 1, "rules": rules}))
    assert len(charter.rules) == 64


def test_empty_rules_rejected():
    with pytest.raises(CharterError, match="at least one rule"):
        parse_charter(charter_bytes({"version": 1, "rules": []}))


def test_rules_not_array_rejected():
    with pytest.raises(CharterError, match="array"):
        parse_charter(charter_bytes({"version": 1, "rules": {}}))


def test_rule_missing_budget_rejected():
    raw = {"version": 1, "rules": [{"id": "r", "tools": ["x"]}]}
    with pytest.raises(CharterError, match="at least one of"):
        parse_charter(charter_bytes(raw))


def test_invalid_rule_id_rejected():
    for bad in ("", " leading", "trailing ", "a" * 65, "has space",
                "semi;colon", "naïve"):
        raw = {"version": 1, "rules": [{"id": bad, "tools": ["x"],
                                        "max_calls": 1}]}
        with pytest.raises(CharterError):
            parse_charter(charter_bytes(raw))


def test_rule_id_64_chars_ok():
    raw = {"version": 1, "rules": [{"id": "a" * 64, "tools": ["x"],
                                    "max_calls": 1}]}
    assert parse_charter(charter_bytes(raw)).rules[0].id == "a" * 64


def test_invalid_tool_pattern_rejected():
    for bad in ("", "a" * 65, "sp ace", "brack[et]", "p|ipe", "semi;",
                "tab\there", "ampe&rand"):
        raw = {"version": 1, "rules": [{"id": "r", "tools": [bad],
                                        "max_calls": 1}]}
        with pytest.raises(CharterError, match="pattern"):
            parse_charter(charter_bytes(raw))


def test_double_star_pattern_accepted_as_valid_charset():
    # 'star**' is valid charset and fnmatch semantics; must parse cleanly.
    raw = {"version": 1, "rules": [{"id": "r", "tools": ["star**"],
                                    "max_calls": 1}]}
    assert parse_charter(charter_bytes(raw)).rules[0].patterns == ("star**",)


def test_tool_patterns_need_one_entry():
    raw = {"version": 1, "rules": [{"id": "r", "tools": [], "max_calls": 1}]}
    with pytest.raises(CharterError, match="non-empty"):
        parse_charter(charter_bytes(raw))


def test_too_many_patterns_rejected():
    raw = {"version": 1, "rules": [
        {"id": "r", "tools": [f"t{i}" for i in range(17)], "max_calls": 1}]}
    with pytest.raises(CharterError, match="too many patterns"):
        parse_charter(charter_bytes(raw))


def test_bad_scope_rejected():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": 1,
                      "scope": "hour"}]}
    with pytest.raises(CharterError, match="scope"):
        parse_charter(charter_bytes(raw))


def test_window_bounds_enforced():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": 1,
                      "window_seconds": 0}]}
    with pytest.raises(CharterError):
        parse_charter(charter_bytes(raw))
    raw["rules"][0]["window_seconds"] = 7 * 86400 + 1
    with pytest.raises(CharterError):
        parse_charter(charter_bytes(raw))


def test_window_only_rule_ok():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": 1,
                      "window_seconds": 60}]}
    charter = parse_charter(charter_bytes(raw))
    assert charter.rules[0].window_seconds == 60


def test_bad_defaults_scope_rejected():
    raw = {"version": 1, "defaults": {"scope": "galaxy"},
           "rules": MINIMAL["rules"]}
    with pytest.raises(CharterError, match="scope"):
        parse_charter(charter_bytes(raw))


def test_bad_ttl_rejected():
    raw = {"version": 1, "defaults": {"receipt_ttl_seconds": 0},
           "rules": MINIMAL["rules"]}
    with pytest.raises(CharterError):
        parse_charter(charter_bytes(raw))
    raw["defaults"]["receipt_ttl_seconds"] = 3601
    with pytest.raises(CharterError):
        parse_charter(charter_bytes(raw))


def test_bad_wall_seconds_rejected():
    raw = {"version": 1, "max_wall_seconds": 0, "rules": MINIMAL["rules"]}
    with pytest.raises(CharterError):
        parse_charter(charter_bytes(raw))


def test_not_json_rejected():
    with pytest.raises(CharterError, match="valid JSON"):
        parse_charter(b"this is not json")


def test_not_object_rejected():
    with pytest.raises(CharterError, match="object"):
        parse_charter(b"[1,2,3]")


def test_not_utf8_rejected():
    with pytest.raises(CharterError, match="UTF-8"):
        parse_charter(b'{"version":1,"rules":[\xff\xfe]}')


def test_oversize_rejected():
    blob = b'{"version":1,"rules":[{"id":"' + b"a" * (1024 * 1024 + 8) + \
           b'","tools":["x"],"max_calls":1}]}'
    with pytest.raises(CharterError, match="1 MiB"):
        parse_charter(blob)


def test_deep_nesting_rejected():
    inner = '{"max_calls":1}'
    deep = inner
    for _ in range(24):
        deep = '{"x":' + deep + "}"
    raw = ('{"version":1,"rules":[{"id":"a","tools":["x"],'
           '"max_calls":1,"note":' + deep + "}]}").encode("utf-8")
    with pytest.raises(CharterError, match="deep"):
        parse_charter(raw)


def test_moderate_nesting_accepted():
    raw = {"version": 1,
           "rules": [{"id": "r", "tools": ["x"], "max_calls": 1,
                      "note": {"a": {"b": {"c": [1, 2, {"d": 3}]}}}}]}
    # note is unknown -> must be rejected for a DIFFERENT reason
    with pytest.raises(CharterError, match="unknown"):
        parse_charter(charter_bytes(raw))


def test_charter_error_is_valueerror():
    # Callers catching ValueError still get fail-closed behavior.
    assert issubclass(CharterError, ValueError)
