"""Allow `python -m agent_shield` invocation."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
