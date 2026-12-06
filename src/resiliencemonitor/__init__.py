"""resilience-monitor: drift detection and tamper-evident audit logging for AI decision systems."""
from .auditchain import append, fingerprint, log_decision, oversight_summary, verify
from .driftwatch import compare, ks_test, psi

__version__ = "0.1.0"
__all__ = ["append", "fingerprint", "log_decision", "oversight_summary", "verify",
           "compare", "ks_test", "psi"]
