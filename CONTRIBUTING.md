# Contributing

Thanks for looking at MeterFuse. It is a security tool, so
contributions follow a few non-negotiable rules.

## Ground rules

1. **Fail closed or it does not land.** Any new input path (CLI flag,
   charter field, ledger field) needs a charset/range validation and a
   test proving the fault case denies.
2. **Zero runtime dependencies.** Python 3.10+ stdlib only. Dev
   dependencies (pytest) stay in `requirements-dev.txt`.
3. **Offline only.** No sockets, no subprocesses in the engine. The
   import-audit test will reject new network modules.
4. **Honest verdicts.** A test that was not run is NOT RUN, never
   PASS. Never fabricate evidence values.

## Workflow

```
pip install -r requirements-dev.txt
pytest tests/ -q                 # keep all 148 green
python3 -m meterfuse selfcheck   # keep all 17 invariants green
python3 demo/run_demo.py         # keep the pipeline honest
```

- Add regression tests for every bug you fix (the adversarial suite in
  `tests/test_security.py` is the pattern to follow).
- Update `CHANGELOG.md` and, for behavior changes,
  `references/budget-guide.md`.
- Keep reports injection-safe: any new rendered field goes through
  `meterfuse.render.esc` or a charset validator.

## Reporting security issues

See SECURITY.md. Bypass and fail-open reports are treated as high
priority.
