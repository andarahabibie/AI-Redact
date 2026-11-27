import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PII_WORK_DIR", tempfile.mkdtemp(prefix="pii-pytest-work-"))
os.environ.setdefault("PII_LEGAL_DIR", str(ROOT / "legal_data"))
