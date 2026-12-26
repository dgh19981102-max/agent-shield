"""AgentShield — Zero-dependency runtime firewall for AI coding agents."""

from .engine import AgentShield, AuditRecord, ShieldResult
from .policy import Action, Layer, PolicyConfig, Severity

__all__ = [
    "Action",
    "AgentShield",
    "AuditRecord",
    "Layer",
    "PolicyConfig",
    "Severity",
    "ShieldResult",
]
__version__ = "0.1.0"
