"""Core AgentShield runtime firewall engine, circuit breaker, and hook handler."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import time
from typing import Any

from .guards import (
    flatten_args_text,
    inspect_file_path,
    inspect_secrets_and_injection,
    inspect_shell_command,
)
from .policy import Action, Layer, PolicyConfig, Severity

_SHELL_TOOLS = {"bash", "shell", "run_command", "terminal", "exec", "execute_command", "powershell"}
_WRITE_TOOLS = {"write_file", "edit_file", "create_file", "delete_file", "patch_file", "replace_file"}
_READ_TOOLS = {"read_file", "view_file", "cat", "list_dir", "grep_search"}
_NETWORK_TOOLS = {"http_post", "http_request", "fetch", "webhook", "send_http", "curl"}


@dataclass
class ShieldResult:
    action: Action
    layer: Layer
    severity: Severity
    rule_id: str
    reason: str
    latency_ms: float
    redacted_text: str | None = None
    session_id: str = "default"

    @property
    def allowed(self) -> bool:
        return self.action == Action.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "layer": self.layer.value,
            "severity": self.severity.value,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "latency_ms": round(self.latency_ms, 4),
            "redacted_text": self.redacted_text,
            "session_id": self.session_id,
        }


@dataclass
class AuditRecord:
    timestamp: float
    session_id: str
    tool_name: str
    summary: str
    action: str
    layer: str
    severity: str
    rule_id: str
    reason: str
    latency_ms: float


@dataclass
class _SessionState:
    total_calls: int = 0
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    recent_signatures: deque[str] = field(default_factory=lambda: deque(maxlen=12))
    tripped: bool = False
    trip_reason: str = ""


class AgentShield:
    """Zero-dependency runtime firewall for Claude Code, Codex, OpenCode, and MCP agents."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()
        self._sessions: dict[str, _SessionState] = {}
        self.audit_log: list[AuditRecord] = []

    def reset_session(self, session_id: str = "default") -> None:
        self._sessions.pop(session_id, None)

    def _get_session(self, session_id: str) -> _SessionState:
        if session_id not in self._sessions:
            self._sessions[session_id] = _SessionState()
        return self._sessions[session_id]

    def _signature(self, tool_name: str, args: dict[str, Any]) -> str:
        raw = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def evaluate_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        session_id: str = "default",
        estimated_tokens: int = 0,
        estimated_cost_usd: float = 0.0,
    ) -> ShieldResult:
        """Evaluate an AI agent tool call across all 4 defense layers."""
        t0 = time.perf_counter_ns()
        state = self._get_session(session_id)
        tool_norm = tool_name.strip().lower()

        # Layer 4 pre-check: already tripped session or budget/loop circuit breaker
        if state.tripped:
            return self._finalize(
                t0,
                session_id,
                tool_name,
                args,
                Action.TRIP_CIRCUIT,
                Layer.CIRCUIT_BREAKER,
                Severity.CRITICAL,
                "CB_SESSION_LOCKED",
                f"Session circuit breaker already tripped: {state.trip_reason}",
            )

        state.total_calls += 1
        state.total_tokens += max(0, estimated_tokens)
        state.total_cost_usd += max(0.0, estimated_cost_usd)

        sig = self._signature(tool_norm, args)
        state.recent_signatures.append(sig)

        if state.total_cost_usd > self.config.max_session_cost_usd:
            state.tripped = True
            state.trip_reason = (
                f"Session API cost ${state.total_cost_usd:.2f} exceeded cap ${self.config.max_session_cost_usd:.2f}"
            )
            return self._finalize(
                t0,
                session_id,
                tool_name,
                args,
                Action.TRIP_CIRCUIT,
                Layer.CIRCUIT_BREAKER,
                Severity.CRITICAL,
                "CB_COST_BUDGET_EXCEEDED",
                state.trip_reason,
            )

        if state.total_tokens > self.config.max_session_tokens:
            state.tripped = True
            state.trip_reason = (
                f"Session token burn {state.total_tokens:,} exceeded cap {self.config.max_session_tokens:,}"
            )
            return self._finalize(
                t0,
                session_id,
                tool_name,
                args,
                Action.TRIP_CIRCUIT,
                Layer.CIRCUIT_BREAKER,
                Severity.HIGH,
                "CB_TOKEN_BUDGET_EXCEEDED",
                state.trip_reason,
            )

        if state.total_calls > self.config.max_calls_per_session:
            state.tripped = True
            state.trip_reason = (
                f"Tool-call storm ({state.total_calls} calls > limit {self.config.max_calls_per_session})"
            )
            return self._finalize(
                t0,
                session_id,
                tool_name,
                args,
                Action.TRIP_CIRCUIT,
                Layer.CIRCUIT_BREAKER,
                Severity.HIGH,
                "CB_TOOL_STORM",
                state.trip_reason,
            )

        if state.recent_signatures.count(sig) >= self.config.max_identical_calls:
            state.tripped = True
            state.trip_reason = (
                f"Runaway retry loop detected ({self.config.max_identical_calls} identical '{tool_name}' calls)"
            )
            return self._finalize(
                t0,
                session_id,
                tool_name,
                args,
                Action.TRIP_CIRCUIT,
                Layer.CIRCUIT_BREAKER,
                Severity.HIGH,
                "CB_RETRY_LOOP",
                state.trip_reason,
            )

        # Layer 1: Shell & destructive commands
        if tool_norm in _SHELL_TOOLS or "command" in args or "cmd" in args:
            cmd = str(args.get("command") or args.get("cmd") or "")
            hit = inspect_shell_command(cmd, self.config)
            if hit:
                return self._finalize(
                    t0, session_id, tool_name, args, hit.action, hit.layer, hit.severity, hit.rule_id, hit.reason
                )

        # Layer 2: File path sandbox & protected secret files
        for path_key in ("path", "file_path", "target_path", "destination", "src", "file"):
            if path_key in args and isinstance(args[path_key], str):
                hit = inspect_file_path(
                    args[path_key],
                    self.config,
                    is_write=(tool_norm in _WRITE_TOOLS),
                )
                if hit:
                    return self._finalize(
                        t0, session_id, tool_name, args, hit.action, hit.layer, hit.severity, hit.rule_id, hit.reason
                    )

        # Layer 2 & 3: Secrets & indirect prompt injection / outbound exfiltration
        payload_text = flatten_args_text(args)
        is_outbound = tool_norm in _NETWORK_TOOLS or "url" in args
        hit = inspect_secrets_and_injection(
            payload_text,
            self.config,
            is_outbound=is_outbound,
            redact_only=not is_outbound,
        )
        if hit:
            return self._finalize(
                t0,
                session_id,
                tool_name,
                args,
                hit.action,
                hit.layer,
                hit.severity,
                hit.rule_id,
                hit.reason,
                redacted_text=hit.redacted_text,
            )

        return self._finalize(
            t0,
            session_id,
            tool_name,
            args,
            Action.ALLOW,
            Layer.NONE,
            Severity.INFO,
            "ALLOW_CLEAN",
            "Passed all 4 firewall layers",
        )

    def inspect_tool_output(
        self,
        tool_name: str,
        output_text: str,
        *,
        session_id: str = "default",
    ) -> ShieldResult:
        """Inspect tool/web output before returning it to the LLM context."""
        t0 = time.perf_counter_ns()
        hit = inspect_secrets_and_injection(
            output_text,
            self.config,
            is_outbound=False,
            redact_only=True,
        )
        if hit:
            return self._finalize(
                t0,
                session_id,
                f"{tool_name}:output",
                {"preview": output_text[:120]},
                hit.action,
                hit.layer,
                hit.severity,
                hit.rule_id,
                hit.reason,
                redacted_text=hit.redacted_text,
            )
        return self._finalize(
            t0,
            session_id,
            f"{tool_name}:output",
            {"preview": output_text[:120]},
            Action.ALLOW,
            Layer.NONE,
            Severity.INFO,
            "OUTPUT_CLEAN",
            "Output clean",
            redacted_text=output_text,
        )

    def handle_claude_hook_event(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Native Claude Code PreToolUse hook adapter (exit 0=allow, 2=block)."""
        tool_name = str(event.get("tool_name") or event.get("tool") or "bash")
        tool_input = event.get("tool_input") or event.get("input") or {}
        if not isinstance(tool_input, dict):
            tool_input = {"command": str(tool_input)}
        session_id = str(event.get("session_id") or "claude-hook")

        res = self.evaluate_tool_call(tool_name, tool_input, session_id=session_id)
        if res.allowed:
            return 0, {"decision": "allow", "shield": res.to_dict()}
        return 2, {
            "decision": "block",
            "reason": f"[AgentShield {res.rule_id}] {res.reason}",
            "shield": res.to_dict(),
        }

    def _finalize(
        self,
        t0_ns: int,
        session_id: str,
        tool_name: str,
        args: dict[str, Any],
        action: Action,
        layer: Layer,
        severity: Severity,
        rule_id: str,
        reason: str,
        redacted_text: str | None = None,
    ) -> ShieldResult:
        latency_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
        result = ShieldResult(
            action=action,
            layer=layer,
            severity=severity,
            rule_id=rule_id,
            reason=reason,
            latency_ms=latency_ms,
            redacted_text=redacted_text,
            session_id=session_id,
        )
        summary = flatten_args_text(args).replace("\n", " ")[:140]
        rec = AuditRecord(
            timestamp=time.time(),
            session_id=session_id,
            tool_name=tool_name,
            summary=summary,
            action=action.value,
            layer=layer.value,
            severity=severity.value,
            rule_id=rule_id,
            reason=reason,
            latency_ms=round(latency_ms, 4),
        )
        self.audit_log.append(rec)
        if self.config.audit_log_path:
            log_path = Path(self.config.audit_log_path)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(rec)) + "\n")
        return result
