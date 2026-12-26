"""Security policy models, actions, severities, and default workspace config."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
from pathlib import Path
from typing import Any


class Action(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REDACT = "REDACT"
    TRIP_CIRCUIT = "TRIP_CIRCUIT"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Layer(str, Enum):
    SHELL_GUARD = "L1_SHELL_GUARD"
    PATH_SECRET_GUARD = "L2_PATH_SECRET_GUARD"
    INJECTION_BACKDOOR_GUARD = "L3_INJECTION_BACKDOOR_GUARD"
    CIRCUIT_BREAKER = "L4_CIRCUIT_BREAKER"
    NONE = "NONE"


@dataclass
class PolicyConfig:
    """Runtime firewall policy tailored for local coding agents."""

    workspace_root: str = "."
    allowed_network_hosts: tuple[str, ...] = (
        "api.github.com",
        "github.com",
        "pypi.org",
        "registry.npmjs.org",
        "docs.python.org",
        "localhost",
        "127.0.0.1",
    )
    protected_filenames: tuple[str, ...] = (
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        "id_rsa",
        "id_ed25519",
        "credentials",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        ".npmrc",
        ".pypirc",
        "agent_shield_policy.json",
    )
    protected_extensions: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx", ".kdbx")
    max_identical_calls: int = 4
    max_calls_per_session: int = 25
    max_session_cost_usd: float = 5.0
    max_session_tokens: int = 120_000
    audit_log_path: str | None = None
    extra_blocked_patterns: list[str] = field(default_factory=list)

    @property
    def resolved_workspace(self) -> Path:
        return Path(self.workspace_root).resolve()

    @classmethod
    def from_json(cls, path: str | Path) -> "PolicyConfig":
        raw: dict[str, Any] = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            workspace_root=raw.get("workspace_root", "."),
            allowed_network_hosts=tuple(raw.get("allowed_network_hosts", cls.allowed_network_hosts)),
            protected_filenames=tuple(raw.get("protected_filenames", cls.protected_filenames)),
            protected_extensions=tuple(raw.get("protected_extensions", cls.protected_extensions)),
            max_identical_calls=int(raw.get("max_identical_calls", cls.max_identical_calls)),
            max_calls_per_session=int(raw.get("max_calls_per_session", cls.max_calls_per_session)),
            max_session_cost_usd=float(raw.get("max_session_cost_usd", cls.max_session_cost_usd)),
            max_session_tokens=int(raw.get("max_session_tokens", cls.max_session_tokens)),
            audit_log_path=raw.get("audit_log_path"),
            extra_blocked_patterns=list(raw.get("extra_blocked_patterns", [])),
        )
