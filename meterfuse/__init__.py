"""MeterFuse - the pre-call budget gate for AI agents."""

from .charter import Charter, CharterError, Rule, load_charter, parse_charter
from .engine import EngineFault, MeterFuse, load_engine
from .ledger import Ledger, LedgerError, LedgerLocked
from .verdict import ALLOW, DENY, FAIL_CLOSED, Receipt, Verdict

__version__ = "1.0.0"

__all__ = [
    "ALLOW", "DENY", "FAIL_CLOSED", "Charter", "CharterError", "EngineFault",
    "Ledger", "LedgerError", "LedgerLocked", "MeterFuse", "Receipt", "Rule",
    "Verdict", "load_charter", "load_engine", "parse_charter",
]
