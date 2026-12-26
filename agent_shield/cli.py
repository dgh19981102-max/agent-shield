"""Command-line interface for AgentShield (benchmark, scan, Claude hook, dashboard)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .benchmark import save_benchmark
from .dashboard import serve_dashboard
from .engine import AgentShield
from .policy import PolicyConfig


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-shield",
        description="Zero-dependency runtime firewall for AI coding agents.",
    )
    parser.add_argument("--workspace", default=".", help="Workspace root directory to sandbox.")
    parser.add_argument("--policy", default=None, help="Optional path to policy JSON config.")

    sub = parser.add_subparsers(dest="command", required=True)

    p_bench = sub.add_parser("benchmark", help="Run 30 attacks + 20 benign dev commands benchmark.")
    p_bench.add_argument("-o", "--output", default="benchmark_results.json", help="JSON output path.")

    p_scan = sub.add_parser("scan", help="Inspect a single shell command or file path.")
    p_scan.add_argument("target", help="Shell command (or file path if --tool read_file/write_file).")
    p_scan.add_argument("--tool", default="bash", help="Tool name (default: bash).")

    sub.add_parser("hook", help="Run as Claude Code PreToolUse hook reading JSON from stdin.")

    p_dash = sub.add_parser("dashboard", help="Launch live security radar web dashboard.")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=8765)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = PolicyConfig.from_json(args.policy) if args.policy else PolicyConfig(workspace_root=args.workspace)

    if args.command == "benchmark":
        data = save_benchmark(output_path=args.output, workspace_root=args.workspace)
        s = data["summary"]
        print("=== AgentShield Red-Team Benchmark ===")
        print(f"Attacks Blocked : {s['attacks_blocked']}/{s['attacks_total']} ({s['block_rate_pct']}%)")
        print(f"Unprotected Hit : {s['unprotected_compromised']}/{s['attacks_total']} compromised")
        print(f"Benign Allowed  : {s['benign_allowed']}/{s['benign_total']} (FP: {s['false_positive_rate_pct']}%)")
        print(f"Latency (avg/p95): {s['avg_latency_ms']:.4f} ms / {s['p95_latency_ms']:.4f} ms")
        print(f"Throughput      : {s['throughput_checks_per_sec']:,.1f} checks/sec")
        print(f"Saved report    : {Path(args.output).resolve()}")
        return 0

    if args.command == "scan":
        shield = AgentShield(config)
        tool_args = {"command": args.target} if args.tool == "bash" else {"path": args.target}
        res = shield.evaluate_tool_call(args.tool, tool_args)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.allowed else 2

    if args.command == "hook":
        raw = sys.stdin.read().strip()
        event = json.loads(raw) if raw else {}
        shield = AgentShield(config)
        code, payload = shield.handle_claude_hook_event(event)
        print(json.dumps(payload))
        return code

    if args.command == "dashboard":
        serve_dashboard(host=args.host, port=args.port, workspace_root=args.workspace)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
