"""Penyimpanan sementara lokal bersama API/worker pada satu host.

Semua dokumen ada di volume terenkripsi. Jangan menaruh teks PII dalam Redis,
log, nama berkas, atau argumentasi Celery.
"""
from __future__ import annotations
import json
import os
import re
import shutil
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

import settings

DOC_RE = re.compile(r"^[0-9a-f]{32}$")


def document_dir(doc_id: str) -> Path:
    if not DOC_RE.fullmatch(doc_id):
        raise ValueError("doc_id invalid")
    return settings.WORK_DIR / doc_id


def prepare_doc_dir(doc_id: str) -> Path:
    settings.WORK_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    d = document_dir(doc_id)
    d.mkdir(mode=0o700, parents=False, exist_ok=False)
    (d / "previews").mkdir(mode=0o700)
    return d


def atomic_bytes(path: Path, data: bytes):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp_")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def atomic_json(path: Path, value: dict):
    atomic_bytes(path, json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _tuplify(value):
    if isinstance(value, list):
        return tuple(_tuplify(v) for v in value)
    if isinstance(value, dict):
        return {k: _tuplify(v) for k, v in value.items()}
    return value


def save_analysis(doc_id: str, extracted, entities, included, timings):
    # JSON, tidak pernah pickle/deserialisasi objek tak terpercaya.
    atomic_json(document_dir(doc_id) / "analysis.json", {
        "format": extracted.fmt,
        "document": {"fmt": extracted.fmt, "text": extracted.text,
                     "pages": extracted.pages, "units": [asdict(u) for u in extracted.units], "meta": extracted.meta},
        "entities": [e.to_dict() for e in entities],
        "included": sorted(included),
        "timings": {k: round(float(v), 2) for k, v in timings.items()},
        "revision": 0,
    })


def load_analysis(doc_id: str) -> dict:
    return read_json(document_dir(doc_id) / "analysis.json")


def reconstruct(data: dict):
    # ref seperti ('docx_t', ('document.xml', 3, 2)) perlu hashable.
    import pii_core as core
    d = data["document"]
    units = [core.Unit(int(u["start"]), int(u["end"]), _tuplify(u["ref"])) for u in d["units"]]
    doc = core.ExtractedDoc(d["fmt"], d["text"], units, int(d["pages"]), d.get("meta", {}))
    entities = [core.Entity(**e) for e in data["entities"]]
    return doc, entities


def safe_filename(name: str, fmt: str) -> str:
    # Hanya ekstensi, nama tampilan berisi karakter terbatas; tidak menjadi filesystem path.
    candidate = str(name).replace("\\", "/").split("/")[-1]
    basename = re.sub(r"[^A-Za-z0-9._-]", "_", candidate)[:110].strip("._-")
    if not basename:
        basename = "dokumen"
    ext = {"pdf": ".pdf", "docx": ".docx", "xlsx": ".xlsx", "txt": ".txt", "image": ".png"}[fmt]
    if fmt == "image" and candidate.lower().endswith((".jpg", ".jpeg")):
        ext = ".jpg"
    return (basename.rsplit(".", 1)[0][:100] or "dokumen") + "_redaksi" + ext


def remove_doc_files(doc_id: str):
    d = document_dir(doc_id)
    # folder dasar ditetapkan oleh server; input dari klien hanya doc_id regex.
    if d.exists() and not d.is_symlink():
        shutil.rmtree(d)


def cleanup_document(r, doc_id: str, *, force: bool = False) -> bool:
    """Hapus data dokumen dan Redis; hormati lock worker, kecuali force saat task memiliki lock."""
    if not force and r.exists(f"doc_lock:{doc_id}"):
        return False
    remove_doc_files(doc_id)
    pipe = r.pipeline()
    pipe.delete(f"doc:{doc_id}")
    pipe.zrem("doc_expirations", doc_id)
    pipe.execute()
    return True


def cleanup_expired(r):
    now = int(time.time())
    for doc_id in r.zrangebyscore("doc_expirations", 0, now, start=0, num=250):
        if DOC_RE.fullmatch(doc_id):
            cleanup_document(r, doc_id)
        else:
            r.zrem("doc_expirations", doc_id)
    # Recovery jika Redis kehilangan indeks atau mati pada saat cleanup.
    if settings.WORK_DIR.exists():
        for d in settings.WORK_DIR.iterdir():
            if not d.is_dir() or d.is_symlink() or not DOC_RE.fullmatch(d.name):
                continue
            if now - int(d.stat().st_mtime) >= settings.DOC_TTL + 900:
                cleanup_document(r, d.name)
