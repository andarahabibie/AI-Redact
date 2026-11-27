"""Worker Celery pool solo. Model disiapkan sebelum worker mulai konsumsi job.

Jalankan dengan: python scripts/start_worker.py
Satu proses worker per GPU: concurrency=1, jangan prefork setelah CUDA diinisialisasi.
"""
from __future__ import annotations
import json
import logging
import os
import threading
import time
from pathlib import Path

from celery import Celery
from redis import Redis

import settings
from storage import document_dir, save_analysis, load_analysis, reconstruct, atomic_bytes, atomic_json, cleanup_expired

os.environ.setdefault("PII_LEGAL_DIR", str(Path(__file__).parent / "legal_data"))
logger = logging.getLogger("pii_worker")
celery_app = Celery("pii_redaksi", broker=settings.REDIS_URL, backend=settings.REDIS_URL)
celery_app.conf.update(
    task_default_queue=settings.QUEUE,
    task_serializer="json", result_serializer="json", accept_content=["json"],
    task_track_started=True, task_acks_late=True, worker_prefetch_multiplier=1,
    task_reject_on_worker_lost=False,  # hindari requeue tanpa batas bila OOM
    broker_transport_options={"visibility_timeout": 3600},
    result_expires=3600,
    task_publish_retry=False,
    timezone="Asia/Jakarta",
    beat_schedule={"cleanup-expired": {"task": "worker.cleanup_expired_task", "schedule": 60.0,
                                       "options": {"queue": "pii_maintenance"}}},
)

_DETECTOR = None
_OCR_INFO = None


def redis_client() -> Redis:
    return Redis.from_url(settings.REDIS_URL, decode_responses=True, health_check_interval=30)


def initialize_models():
    """Prewarm di proses worker SOLO sebelum konsumsi antrean.

    NER wajib tersedia jika PII_REQUIRE_NER=1, OCR GPU wajib bila PII_REQUIRE_GPU=1.
    Model INT8 sebaiknya sudah diekspor pada volume model saat deployment.
    """
    global _DETECTOR, _OCR_INFO
    if _DETECTOR is not None:
        return
    import pii_core as core
    core.NER_DIR = os.environ.get("PII_NER_DIR", "/models/ner_int8")
    core.NER_MODEL_ID = os.environ.get("PII_NER_MODEL", core.NER_MODEL_ID)
    # Model OCR ONNXRuntime: sesi GPU hanya bila provider tersedia.
    _OCR_INFO = core.init_ocr(workers=int(os.environ.get("PII_OCR_WORKERS", "1")))
    if os.environ.get("PII_REQUIRE_GPU", "0") == "1" and _OCR_INFO["device"] != "GPU":
        raise RuntimeError("OCR CUDA wajib, tetapi GPU/provider tidak aktif")
    detector = core.HybridDetector(use_ner=True)
    if os.environ.get("PII_REQUIRE_NER", "1") == "1" and detector.ner is None:
        raise RuntimeError("Model NER wajib tetapi gagal dimuat")
    _DETECTOR = detector
    logger.info("Worker models ready gpu=%s ner=%s", _OCR_INFO["device"], bool(detector.ner))


def _update(r, doc_id, **values):
    if r.exists(f"doc:{doc_id}"):
        r.hset(f"doc:{doc_id}", mapping={k: str(v) for k, v in values.items()})


def _alive(r, doc_id):
    rec = r.hgetall(f"doc:{doc_id}")
    return rec if rec and int(rec.get("expires_at", "0")) > int(time.time()) else None


def _progress(r, doc_id, stage, progress):
    _update(r, doc_id, stage=stage, progress=progress)


def render_previews(doc_id: str, data: bytes, extracted, r: Redis):
    """JPEG per halaman maksimal 1100px, kualitas 75. Tidak menggunakan base64."""
    import fitz
    from PIL import Image
    from io import BytesIO
    out_dir = document_dir(doc_id) / "previews"
    dims = []
    if extracted.fmt == "pdf":
        with fitz.open(stream=data, filetype="pdf") as pdf:
            if len(pdf) > settings.MAX_PAGES:
                raise ValueError("page_limit")
            for i, page in enumerate(pdf):
                width, height = float(page.rect.width), float(page.rect.height)
                if width <= 0 or height <= 0 or width > 3000 or height > 3000:
                    raise ValueError("page_geometry_limit")
                dims.append({"width": width, "height": height})
                scale = min(1100.0 / width, 1.7)
                pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale), alpha=False, colorspace=fitz.csRGB)
                atomic_bytes(out_dir / f"page_{i:04d}.jpg", pix.tobytes("jpeg", jpg_quality=75))
                del pix
                _progress(r, doc_id, "render_preview", 70 + int(25 * (i + 1) / len(pdf)))
    elif extracted.fmt == "image":
        with Image.open(BytesIO(data)) as image:
            width, height = image.size
            if width * height > 35_000_000:
                raise ValueError("image_pixel_limit")
            dims.append({"width": width, "height": height})
            view = image.convert("RGB")
            view.thumbnail((1100, 11000))
            buffer = BytesIO()
            view.save(buffer, "JPEG", quality=75, optimize=True)
            atomic_bytes(out_dir / "page_0000.jpg", buffer.getvalue())
    return dims


def _input_guard(data: bytes, filename: str):
    """Tolak PDF >50 hal., ekstensi/tanda tangan palsu, ZIP bombs yang jelas."""
    import io
    import zipfile
    import fitz
    from PIL import Image
    ext = Path(filename.lower()).suffix
    if not data or len(data) > settings.MAX_BYTES:
        raise ValueError("file_size")
    if ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise ValueError("invalid_pdf_magic")
        with fitz.open(stream=data, filetype="pdf") as pdf:
            if pdf.needs_pass or len(pdf) < 1 or len(pdf) > settings.MAX_PAGES:
                raise ValueError("page_limit_or_encrypted")
    elif ext in (".docx", ".xlsx"):
        if not data.startswith(b"PK"):
            raise ValueError("invalid_zip_magic")
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if len(z.infolist()) > 15000 or sum(i.file_size for i in z.infolist()) > 250 * 1024 * 1024:
                raise ValueError("archive_limit")
    elif ext in (".png", ".jpg", ".jpeg"):
        with Image.open(io.BytesIO(data)) as image:
            if image.width * image.height > 35_000_000:
                raise ValueError("image_pixel_limit")
            image.verify()
    elif ext != ".txt":
        raise ValueError("unsupported_format")


@celery_app.task(name="worker.process_document", bind=True, max_retries=0)
def process_document(self, doc_id: str):
    r = redis_client()
    lock = r.lock(f"doc_lock:{doc_id}", timeout=1800, blocking_timeout=3)
    if not lock.acquire(blocking=True):
        return {"status": "skipped_locked"}
    try:
        rec = _alive(r, doc_id)
        if not rec or rec["status"] != "queued":
            return {"status": "skipped_expired"}
        _update(r, doc_id, status="processing", stage="validating", progress=5,
                started_at=int(time.time()))
        initialize_models()
        d = document_dir(doc_id)
        data = (d / "input.bin").read_bytes()
        _input_guard(data, rec["filename"])
        _progress(r, doc_id, "ocr_ner", 20)
        import pii_core as core
        extracted, entities, timings = core.analyze(data, rec["filename"], _DETECTOR)
        _progress(r, doc_id, "analyzed", 68)
        if not _alive(r, doc_id):
            return {"status": "expired"}
        dims = render_previews(doc_id, data, extracted, r)
        save_analysis(doc_id, extracted, entities, core.CATEGORIES, timings)
        atomic_json(d / "preview_meta.json", {"dims": dims, "kind": "pages" if dims else "text"})
        _update(r, doc_id, status="ready", stage="ready_for_review", progress=100,
                total_pages=extracted.pages if dims else 0, detected_count=len(entities),
                format=extracted.fmt, revision=0)
        return {"status": "ready"}
    except Exception as exc:
        logger.error("process failed doc=%s error_type=%s", doc_id, type(exc).__name__)
        _update(r, doc_id, status="failed", stage="analysis_failed", progress=0,
                error_code="PROCESSING_ERROR")
        return {"status": "failed"}
    finally:
        try:
            import pii_core as core
            core._STARTS_CACHE.clear()
        except Exception:
            pass
        lock.release()
        r.close()


@celery_app.task(name="worker.redact_document", bind=True, max_retries=0)
def redact_document(self, doc_id: str, expected_revision: int):
    r = redis_client()
    lock = r.lock(f"doc_lock:{doc_id}", timeout=1800, blocking_timeout=3)
    if not lock.acquire(blocking=True):
        return {"status": "skipped_locked"}
    try:
        rec = _alive(r, doc_id)
        if not rec or rec["status"] != "redacting":
            return {"status": "skipped"}
        state = load_analysis(doc_id)
        if int(state["revision"]) != int(expected_revision):
            _update(r, doc_id, status="ready", stage="review_changed")
            return {"status": "stale"}
        initialize_models()
        import pii_core as core
        extracted, entities = reconstruct(state)
        inc = set(state["included"])
        chosen = [e for e in entities if e.category in inc and e.status != "rejected"]
        # Jika ditemukan temuan yang diputus "biarkan", jangan salah menandai
        # teks identik di sisi lain sebagai sudah diverifikasi hilang.
        rejected_texts = {e.text for e in entities if e.category not in inc or e.status == "rejected"}
        if (entities and not chosen) or any(e.text in rejected_texts for e in chosen):
            _update(r, doc_id, status="ready", stage="verification_failed", progress=100,
                    error_code="AMBIGUOUS_REVIEW")
            return {"status": "verification_failed"}
        secrets = [e.text for e in chosen]
        d = document_dir(doc_id)
        _progress(r, doc_id, "redacting", 15)
        t0 = time.monotonic()
        output = core.redact((d / "input.bin").read_bytes(), extracted, chosen)
        _progress(r, doc_id, "verifying", 75)
        verification = core.verify_redaction(output, extracted.fmt, secrets, doc=extracted, ents=chosen)
        if not verification["passed"]:
            # Output hanya di memori, tidak ditulis jika gagal. Editor boleh review ulang.
            _update(r, doc_id, status="ready", stage="verification_failed", progress=100,
                    error_code="VERIFICATION_FAILED")
            return {"status": "verification_failed"}
        atomic_bytes(d / "redacted.bin", output)
        info = {"passed": True, "leak_count": 0, "ctrl_f_hits": 0,
                "checked": int(verification["checked"]), "redacted": len(chosen),
                "duration_ms": round((time.monotonic() - t0) * 1000)}
        atomic_json(d / "verification.json", info)
        _update(r, doc_id, status="completed", stage="completed", progress=100, error_code="")
        return {"status": "completed"}
    except Exception as exc:
        logger.error("redact failed doc=%s error_type=%s", doc_id, type(exc).__name__)
        _update(r, doc_id, status="ready", stage="redaction_failed", progress=100,
                error_code="REDACTION_ERROR")
        return {"status": "redaction_failed"}
    finally:
        try:
            import pii_core as core
            core._STARTS_CACHE.clear()
        except Exception:
            pass
        lock.release()
        r.close()


@celery_app.task(name="worker.cleanup_expired_task")
def cleanup_expired_task():
    r = redis_client()
    try:
        cleanup_expired(r)
    except Exception as exc:
        logger.error("cleanup failure type=%s", type(exc).__name__)
    finally:
        r.close()


def warm_and_serve():
    # Colab / prototipe lama dihapus. Solo pool tidak mem-fork proses setelah inisialisasi CUDA.
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    initialize_models()  # blocking sebelum Celery membuat consumer. Tidak ada cold-start job.
    name = os.environ.get("WORKER_NAME", "pii1")
    def _heartbeat():
        # Status non-PII untuk readiness. Tidak menyimpan isi dokumen.
        while True:
            try:
                conn = redis_client()
                conn.setex("worker_ready:" + name, 30, str(int(time.time())))
                conn.close()
            except Exception:
                pass
            time.sleep(10)
    threading.Thread(target=_heartbeat, daemon=True, name="worker_readiness").start()
    celery_app.worker_main(["worker", "--pool=solo", "--concurrency=1", "--loglevel=WARNING",
                            "--without-gossip", "--without-mingle", "--without-heartbeat",
                            "--hostname=" + name + "@%h", "-Q", settings.QUEUE])
