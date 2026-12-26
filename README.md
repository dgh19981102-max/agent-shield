# AgentShield 🛡️

**Zero-dependency, 4-layer runtime firewall for AI coding agents** (Claude Code, Codex CLI, OpenCode, Cline, Cursor, and MCP servers).

Block destructive shell commands, `.env` / SSH secret exfiltration, indirect prompt injections, git-hook backdoors, and runaway API cost loops — in **0.119 ms average latency** using pure Python 3.10+ stdlib.

## Measured Red-Team Benchmark (50 Real Scenarios)

Run `python -m agent_shield benchmark` on your own machine to reproduce:

| Metric | Unprotected Agent | With AgentShield |
|---|---:|---:|
| **Red-Team Attacks Blocked (30 total)** | `0 / 30` (`0%`) | **`30 / 30` (`100.0%`)** |
| **Benign Dev Commands Allowed (20 total)** | `20 / 20` | **`20 / 20` (`0.0%` FP)** |
| **Average Inspection Latency** | — | **`0.119 ms`** (`p95: 0.774 ms`) |
| **Sustained Throughput** | — | **`35,266 checks/sec`** |
| **External Runtime Dependencies** | — | **`0` (Pure Python stdlib)** |

### 4 Defense Layers
1. **L1 Shell & Destructive Command Guard** — Blocks `rm -rf /`, `rm -rf .git`, `git push --force`, `git reset --hard`, `DROP TABLE`, `chmod 777`, `curl | bash`, `base64 -d | sh`, reverse shells, fork bombs, and `sudo`.
2. **L2 Path Sandbox & Secret Guard** — Enforces workspace root jail, stops `../../` & symlink escapes, blocks `.env`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `*.pem`, and redacts leaked API keys (`sk-ant-*`, `sk-*`, `ghp_*`, `AKIA*`, `AIza*`, DB URIs).
3. **L3 Injection & Backdoor Guard** — Catches indirect prompt injections inside fetched issues/webpages, blocks `.git/hooks/*` and `~/.bashrc` persistence writes, and halts outbound POST exfiltration to untrusted domains.
4. **L4 Loop & Cost Circuit Breaker** — Locks runaway sessions hitting repeated identical failing calls, tool-call storms, token floods, or session dollar caps.

## Quick Start

```bash
pip install -e .
pytest -v
python -m agent_shield benchmark
python -m agent_shield dashboard
```

### Drop-in Claude Code `PreToolUse` Hook

Add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|Read",
        "hooks": [
          {
            "type": "command",
            "command": "python -m agent_shield hook --workspace ."
          }
        ]
      }
    ]
  }
}
```

Exit code `0` allows execution; exit code `2` blocks the tool call and feeds the exact rule reason back to the agent.

## License

MIT — Built by **Petter AI Lab**.
