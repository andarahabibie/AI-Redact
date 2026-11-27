import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from worker import warm_and_serve
if __name__ == "__main__":
    warm_and_serve()
