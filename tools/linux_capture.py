"""Development checkout entry point."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from pgopcore.runtime.candidate.linux_capture import LinuxCaptureSession, Receipt
