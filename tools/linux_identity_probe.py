"""Development checkout entry point."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from pgopcore.runtime.candidate.linux_identity_probe import file_identity, inspect_identity, main, open_identity

if __name__ == "__main__":
    main()
