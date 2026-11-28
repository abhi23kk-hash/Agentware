"""Run the hostile-input matrix and emit deterministic JSONL trace rows."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cosigner.trap_harness import run_trap_harness


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write JSONL traces to this path instead of stdout")
    args = parser.parse_args()
    rows = run_trap_harness()
    text = "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    mismatches = [row for row in rows if row["actual"] != row["expected"]]
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
