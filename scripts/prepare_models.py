"""Dijalankan sekali di host deployment sebelum worker mulai.

Contoh: docker compose run --rm --no-deps -v pii-redaksi_pii_models:/models/ner_int8 worker python scripts/prepare_models.py
Dengan model sudah ada, tidak perlu mengunduh ulang saat worker menyala.
"""
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pii_core as core
out = os.environ.get("PII_NER_DIR", "/models/ner_int8")
model = os.environ.get("PII_NER_MODEL", core.NER_MODEL_ID)
Path(out).mkdir(parents=True, exist_ok=True)
if not (Path(out) / "model.int8.onnx").exists():
    core.NEREngine._export_and_quantize(model, out)
assert (Path(out) / "model.int8.onnx").is_file()
print("NER INT8 model is prepared")
