"""Start the action CLI with the bundled package ahead of the consumer checkout."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from open_security_agent.__main__ import entrypoint

if __name__ == "__main__":
    entrypoint()
