import sys
from pathlib import Path

# Make "security_agent" importable when pytest is started from any directory.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
