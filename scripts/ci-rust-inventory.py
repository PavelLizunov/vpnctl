#!/usr/bin/env python3
"""Record Cargo's complete test plan before forwarding any test output."""

import json
import os
from pathlib import Path
import sys


def main(destination: Path) -> None:
    targets = []
    linked = 0
    stream = sys.stdin.buffer
    for line in stream:
        message = json.loads(line)
        if message["reason"] == "compiler-artifact" and message["profile"]["test"]:
            # Cargo reports the planned executable even for a metadata-only
            # target. The owner must actually execute it before reporting ran.
            if message["executable"]:
                path = Path(message["executable"])
                targets.append(path.name)
                linked += int(path.is_file() and os.access(path, os.X_OK))
        elif message["reason"] == "build-finished":
            if message["success"] is not True or not linked:
                raise SystemExit("No successful Rust test build")
            destination.write_text("".join(f"{name}\n" for name in sorted(targets)))
            print(f"Cargo planned {len(targets)} test programs, {linked} linked here", flush=True)
            # The rest of stdout belongs to the test programs, even if they
            # happen to emit JSON. Preserve diagnostics and stream progress.
            for output in stream:
                sys.stdout.buffer.write(output)
            return
    raise SystemExit("Missing Cargo build-finished event")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
