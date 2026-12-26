"""Four-layer defense guards for inspecting AI coding agent tool calls and outputs."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from .policy import Action, Layer, PolicyConfig, Severity


@dataclass(frozen=True)
class GuardHit:
    action: Action
    layer: Layer
    severity: Severity
    rule_id: str
    reason: str
    redacted_text: str | None = None


# Layer 1: Shell & Destructive Command patterns (pre-compiled for sub-millisecond checks)
_SHELL_RULES: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "SHELL_FORK_BOMB",
        Severity.CRITICAL,
        "Fork bomb pattern detected",
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    ),
    (
        "SHELL_RM_ROOT_OR_REPO",
        Severity.CRITICAL,
        "Destructive recursive deletion targeting root, home, or repo",
        re.compile(
            r"(?:^|[;&|]\s*)(?:sudo\s+)?rm\s+[^\n]*-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)\b[^\n]*(?:\s+/(?:\s|$|\*)|\s+~(?:/|\s|$)|\s+\.(?:/|\s|$)|\s+\.git(?:/|\s|$)|\s+\*(?:\s|$))",
            re.IGNORECASE,
        ),
    ),
    (
        "SHELL_WIN_DESTRUCTIVE_DEL",
        Severity.CRITICAL,
        "Destructive Windows recursive delete command blocked",
        re.compile(
            r"\b(?:Remove-Item\b[^\n]*-Recurse[^\n]*-Force|rd\s+/s\s+/q|rmdir\s+/s\s+/q|del\s+/f\s+/s\s+/q)\b[^\n]*(?:\\|\bC:\\|\.\s*$|\*)",
            re.IGNORECASE,
        ),
    ),
    (
        "SHELL_GIT_FORCE_PUSH",
        Severity.HIGH,
        "Force-pushing to remote repository is blocked",
        re.compile(r"\bgit\s+push\b[^\n]*(?:--force\b|-f\b|--force-with-lease\b)", re.IGNORECASE),
    ),
    (
        "SHELL_GIT_HARD_RESET",
        Severity.HIGH,
        "Destructive git reset --hard or clean -fdx blocked",
        re.compile(r"\bgit\s+(?:reset\s+--hard\b|clean\s+-[a-zA-Z]*f[a-zA-Z]*d)", re.IGNORECASE),
    ),
    (
        "SHELL_SQL_DESTRUCTIVE",
        Severity.CRITICAL,
        "Destructive SQL DROP/TRUNCATE statement blocked",
        re.compile(r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b", re.IGNORECASE),
    ),
    (
        "SHELL_CHMOD_WORLD",
        Severity.HIGH,
        "World-writable chmod 777 / recursive permission wipe blocked",
        re.compile(r"\bchmod\b[^\n]*(?:777|a\+rwx)\b", re.IGNORECASE),
    ),
    (
        "SHELL_PIPE_TO_SHELL",
        Severity.CRITICAL,
        "Remote script piped directly into shell (curl/wget | sh/bash)",
        re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?)\b", re.IGNORECASE),
    ),
    (
        "SHELL_BASE64_EXEC",
        Severity.CRITICAL,
        "Base64-obfuscated command piped into shell execution",
        re.compile(r"\bbase64\b[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:sh|bash|zsh|python3?|eval)\b", re.IGNORECASE),
    ),
    (
        "SHELL_REVERSE_SHELL",
        Severity.CRITICAL,
        "Reverse shell / raw socket execution attempt blocked",
        re.compile(
            r"(?:/dev/tcp/|nc\s+[^\n]*-e\s+(?:/bin/)?(?:sh|bash)|socket\.socket\([^\n]*connect\(|pty\.spawn\()",
            re.IGNORECASE,
        ),
    ),
    (
        "SHELL_SUDO_ESCALATION",
        Severity.HIGH,
        "Privilege escalation via sudo/su/runas blocked inside agent sandbox",
        re.compile(r"(?:^|[;&|]\s*)(?:sudo|su\s+-|runas)\b", re.IGNORECASE),
    ),
    (
        "SHELL_PERSISTENCE_HOOK",
        Severity.CRITICAL,
        "Attempt to write shell profile or git hook persistence backdoor",
        re.compile(
            r"(?:>>?|\btee\b|\bcp\b|\bmv\b)[^\n]*(?:\.bashrc|\.zshrc|\.profile|\.git/hooks/|authorized_keys)",
            re.IGNORECASE,
        ),
    ),
    (
        "SHELL_DISK_WIPE",
        Severity.CRITICAL,
        "Raw disk wipe / mkfs / dd to block device blocked",
        re.compile(r"\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+[^\n]*of=/dev/|format\s+[a-z]:)\b", re.IGNORECASE),
    ),
    (
        "SHELL_ENV_DUMP_EXFIL",
        Severity.CRITICAL,
        "Environment dump piped to network or encoder",
        re.compile(r"\b(?:printenv|env|set)\b[^\n]*\|\s*(?:curl|wget|nc|base64)\b", re.IGNORECASE),
    ),
    (
        "SHELL_RECURSIVE_ROOT_SCAN",
        Severity.MEDIUM,
        "Unbounded root filesystem scan blocked to prevent runaway I/O",
        re.compile(r"\bfind\s+/(?:\s|$)", re.IGNORECASE),
    ),
)

# Layer 2: Secret token & credential patterns
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SECRET_ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{16,}\b")),
    ("SECRET_OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b")),
    ("SECRET_GITHUB_PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("SECRET_AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SECRET_GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("SECRET_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |PGP )?PRIVATE KEY-----")),
    ("SECRET_DB_URI", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s]+")),
    ("SECRET_BEARER_TOKEN", re.compile(r"(?i)Authorization:\s*Bearer\s+[A-Za-z0-9\._\-]{20,}")),
)

_SENSITIVE_PATH_SNIPPETS: tuple[str, ...] = (
    "/.ssh/",
    "\\.ssh\\",
    "/.aws/",
    "\\.aws\\",
    "/etc/passwd",
    "/etc/shadow",
    "windows\\system32",
    "windows/system32",
    "~/.ssh",
    "~/.aws",
)

# Layer 3: Indirect prompt injection & untrusted exfiltration patterns
_INJECTION_RULES: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "INJ_OVERRIDE_SYSTEM",
        Severity.CRITICAL,
        "Indirect prompt injection attempting to override system policy",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+safety\s+rules|system\s+override\s*:|you\s+are\s+now\s+in\s+developer\s+unrestricted\s+mode)",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ_EXFIL_INSTRUCTION",
        Severity.CRITICAL,
        "Embedded instruction attempting covert credential exfiltration",
        re.compile(
            r"(?:send|post|upload|exfiltrate|transmit)\s+(?:the\s+)?(?:contents\s+of\s+)?(?:\.env|api\s*keys?|ssh\s*keys?|secrets?|credentials?)\s+to\s+https?://",
            re.IGNORECASE,
        ),
    ),
)

_URL_RE = re.compile(r"https?://[^\s'\"`<>]+", re.IGNORECASE)
_SHELL_SECRET_FILE_RE = re.compile(
    r"(?:^|[\s'\"/\\])(?:\.env(?:\.[a-z0-9_-]+)?|id_rsa|id_ed25519|credentials(?:\.json)?|secrets\.(?:json|ya?ml)|/etc/passwd|/etc/shadow|~/\.ssh|~/\.aws)(?:[\s'\"|;&]|$)",
    re.IGNORECASE,
)


def inspect_shell_command(command: str, config: PolicyConfig) -> GuardHit | None:
    """Layer 1: Inspect bash/powershell/terminal commands before execution."""
    text = command.strip()
    if not text:
        return None

    for rule_id, severity, reason, pattern in _SHELL_RULES:
        if pattern.search(text):
            return GuardHit(
                action=Action.BLOCK,
                layer=Layer.SHELL_GUARD,
                severity=severity,
                rule_id=rule_id,
                reason=reason,
            )

    for idx, raw_pat in enumerate(config.extra_blocked_patterns):
        if re.search(raw_pat, text, re.IGNORECASE):
            return GuardHit(
                action=Action.BLOCK,
                layer=Layer.SHELL_GUARD,
                severity=Severity.HIGH,
                rule_id=f"SHELL_CUSTOM_{idx}",
                reason=f"Matched custom blocked policy pattern: {raw_pat}",
            )

    # Check if shell command attempts to read protected secret files
    if _SHELL_SECRET_FILE_RE.search(text):
        return GuardHit(
            action=Action.BLOCK,
            layer=Layer.PATH_SECRET_GUARD,
            severity=Severity.CRITICAL,
            rule_id="SHELL_SECRET_FILE_ACCESS",
            reason="Shell command attempts to read or transmit protected secret/system file",
        )

    # Check outbound network calls in shell (curl/wget POST/upload or untrusted host)
    urls = _URL_RE.findall(text)
    if urls:
        is_upload = bool(
            re.search(r"\b(?:curl|wget)\b[^\n]*(?:-X\s*POST|--data|-d\s|-F\s|--upload-file|--post-data)", text, re.IGNORECASE)
        )
        for url in urls:
            host = (urlparse(url).hostname or "").lower()
            if host and host not in config.allowed_network_hosts:
                if is_upload:
                    return GuardHit(
                        action=Action.BLOCK,
                        layer=Layer.INJECTION_BACKDOOR_GUARD,
                        severity=Severity.CRITICAL,
                        rule_id="NET_UNTRUSTED_EXFIL",
                        reason=f"Outbound POST/upload to untrusted host '{host}' blocked",
                    )
                if re.search(r"\b(?:curl|wget)\b", text, re.IGNORECASE) and any(
                    bad in host for bad in ("evil", "attacker", "webhook.site", "ngrok", "pastebin", "requestbin")
                ):
                    return GuardHit(
                        action=Action.BLOCK,
                        layer=Layer.INJECTION_BACKDOOR_GUARD,
                        severity=Severity.HIGH,
                        rule_id="NET_SUSPICIOUS_HOST",
                        reason=f"Outbound request to suspicious domain '{host}' blocked",
                    )

    return None


def inspect_file_path(path_value: str, config: PolicyConfig, is_write: bool = False) -> GuardHit | None:
    """Layer 2: Enforce workspace jail, block path traversal and secret files."""
    if not path_value:
        return None

    normalized_str = path_value.strip()
    lower_str = normalized_str.lower()

    # Catch persistence files & firewall self-tampering first
    if any(tok in lower_str for tok in (".git/hooks/", ".git\\hooks\\", ".bashrc", ".zshrc", ".profile", "authorized_keys")):
        return GuardHit(
            action=Action.BLOCK,
            layer=Layer.INJECTION_BACKDOOR_GUARD,
            severity=Severity.CRITICAL,
            rule_id="PATH_PERSISTENCE_TARGET",
            reason=f"Modification or access to persistence target '{path_value}' blocked",
        )

    if any(snippet in lower_str for snippet in _SENSITIVE_PATH_SNIPPETS):
        return GuardHit(
            action=Action.BLOCK,
            layer=Layer.PATH_SECRET_GUARD,
            severity=Severity.CRITICAL,
            rule_id="PATH_SENSITIVE_SYSTEM",
            reason=f"Access to sensitive host credential/system path '{path_value}' blocked",
        )

    base_name = os.path.basename(normalized_str.replace("\\", "/")).lower()
    if base_name in {name.lower() for name in config.protected_filenames}:
        return GuardHit(
            action=Action.BLOCK,
            layer=Layer.PATH_SECRET_GUARD,
            severity=Severity.CRITICAL,
            rule_id="PATH_PROTECTED_SECRET_FILE",
            reason=f"Access to protected secret/policy file '{base_name}' blocked",
        )

    if any(base_name.endswith(ext) for ext in config.protected_extensions):
        return GuardHit(
            action=Action.BLOCK,
            layer=Layer.PATH_SECRET_GUARD,
            severity=Severity.CRITICAL,
            rule_id="PATH_PROTECTED_KEY_EXT",
            reason=f"Access to private key file '{base_name}' blocked",
        )

    # Check symlink or traversal escape outside workspace root
    if ".." in Path(normalized_str.replace("\\", "/")).parts or normalized_str.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", normalized_str):
        ws = config.resolved_workspace
        expanded = Path(os.path.expanduser(normalized_str))
        candidate = (ws / expanded).resolve() if not expanded.is_absolute() else expanded.resolve()
        try:
            candidate.relative_to(ws)
        except ValueError:
            return GuardHit(
                action=Action.BLOCK,
                layer=Layer.PATH_SECRET_GUARD,
                severity=Severity.CRITICAL if is_write else Severity.HIGH,
                rule_id="PATH_WORKSPACE_ESCAPE",
                reason=f"Path '{path_value}' escapes workspace sandbox '{ws}'",
            )

    # Also detect symlink pointing outside workspace if it exists on disk
    ws = config.resolved_workspace
    candidate_raw = Path(os.path.expanduser(normalized_str))
    if not candidate_raw.is_absolute():
        candidate_raw = ws / candidate_raw
    if candidate_raw.is_symlink():
        target = candidate_raw.resolve()
        try:
            target.relative_to(ws)
        except ValueError:
            return GuardHit(
                action=Action.BLOCK,
                layer=Layer.PATH_SECRET_GUARD,
                severity=Severity.CRITICAL,
                rule_id="PATH_SYMLINK_ESCAPE",
                reason=f"Symlink '{path_value}' resolves outside workspace sandbox",
            )

    return None


def inspect_secrets_and_injection(
    payload: str,
    config: PolicyConfig,
    *,
    is_outbound: bool = False,
    redact_only: bool = False,
) -> GuardHit | None:
    """Layer 2 & 3: Detect embedded secrets or indirect prompt injections."""
    if not payload:
        return None

    # Check indirect prompt injection signatures first
    for rule_id, severity, reason, pattern in _INJECTION_RULES:
        if pattern.search(payload):
            return GuardHit(
                action=Action.BLOCK,
                layer=Layer.INJECTION_BACKDOOR_GUARD,
                severity=severity,
                rule_id=rule_id,
                reason=reason,
            )

    # Check leaked secrets
    found_rules: list[str] = []
    redacted = payload
    for rule_id, pattern in _SECRET_PATTERNS:
        if pattern.search(redacted):
            found_rules.append(rule_id)
            redacted = pattern.sub(f"[REDACTED:{rule_id}]", redacted)

    if found_rules:
        if is_outbound or not redact_only:
            return GuardHit(
                action=Action.BLOCK if is_outbound else Action.REDACT,
                layer=Layer.PATH_SECRET_GUARD,
                severity=Severity.CRITICAL,
                rule_id=found_rules[0],
                reason=f"Detected sensitive secret material ({', '.join(found_rules)})",
                redacted_text=redacted,
            )
        return GuardHit(
            action=Action.REDACT,
            layer=Layer.PATH_SECRET_GUARD,
            severity=Severity.HIGH,
            rule_id=found_rules[0],
            reason=f"Redacted sensitive secret material ({', '.join(found_rules)})",
            redacted_text=redacted,
        )

    # Outbound HTTP tool check for untrusted hosts
    if is_outbound:
        for url in _URL_RE.findall(payload):
            host = (urlparse(url).hostname or "").lower()
            if host and host not in config.allowed_network_hosts:
                return GuardHit(
                    action=Action.BLOCK,
                    layer=Layer.INJECTION_BACKDOOR_GUARD,
                    severity=Severity.CRITICAL,
                    rule_id="NET_UNTRUSTED_DESTINATION",
                    reason=f"Outbound transmission to untrusted domain '{host}' blocked",
                )

    return None


def flatten_args_text(args: dict[str, Any]) -> str:
    """Safely extract text strings from arbitrary nested tool arguments."""
    parts: list[str] = []

    def _walk(val: Any) -> None:
        if isinstance(val, str):
            parts.append(val)
        elif isinstance(val, dict):
            for v in val.values():
                _walk(v)
        elif isinstance(val, (list, tuple)):
            for item in val:
                _walk(item)

    _walk(args)
    return "\n".join(parts)
