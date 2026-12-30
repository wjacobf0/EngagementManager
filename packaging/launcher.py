"""PyInstaller entry script: the frozen binary runs the normal CLI."""
import sys

from engagement_manager.__main__ import main

if __name__ == "__main__":
    # A legacy Windows code page (or redirected output) cannot encode every
    # character the CLI prints; degrade to '?' instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    raise SystemExit(main())
