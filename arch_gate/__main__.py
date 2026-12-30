"""Allow running via `python3 -m arch_gate`."""

import sys

from arch_gate.cli import main

if __name__ == "__main__":
    sys.exit(main())
