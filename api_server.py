"""API FastAPI multiproses: login, upload streaming, status, meta, HITL, redaksi, unduh.

Hanya mengelola IO, Redis dan JSON. OCR/NER/redact/verify ada di Celery worker.
"""
from __future__ import annotations
import asyncio
import hashlib
import json
import logging
import os
import time
import uuid
import re
import urllib.parse
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator
from redis import asyncio as aioredis
from starlette.background import BackgroundTask
from starlette.middleware.trustedhost import TrustedHostMiddleware

import settings
from auth import router as auth_router, get_current_user, protect_mutation, verify_doc_owner, get_redis
from storage import (
    prepare_doc_dir, document_dir, atomic_json, read_json, load_analysis, reconstruct,
    remove_doc_files, safe_filename, cleanup_document,
)

log = logging.getLogger("pii_api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_security_config()
    settings.WORK_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(settings.WORK_DIR, 0o700)
    app.state.redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True,
                                        socket_connect_timeout=3, health_check_interval=30)
    await app.state.redis.ping()
    yield
    await app.state.redis.aclose()


app = FastAPI(title="Redaksi PII", version="7.0", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=settings.PUBLIC_CORS,
                   allow_credentials=True, allow_methods=["GET", "POST", "DELETE"],
                   allow_headers=["Content-Type", "X-CSRF-Token"],
                   expose_headers=["X-PII-Verification", "Content-Disposition"])
if settings.APP_ORIGIN:
    from urllib.parse import urlparse
    _host = urlparse(settings.APP_ORIGIN).netloc
    _allowed = list({
        _host,
        "127.0.0.1", "127.0.0.1:8000",
        "localhost", "localhost:8000",
        "172.20.100.30", "172.20.100.30:8000",
    })
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=_allowed)
app.include_router(auth_router)


@app.exception_handler(RequestValidationError)
async def safe_validation_error(request: Request, exc: RequestValidationError):
    # FastAPI secara default bisa menampilkan nilai input yang salah pada detail
    # validasi. Untuk aplikasi PII, kembalikan pesan generik saja.
    return JSONResponse({"detail": "Parameter atau format permintaan tidak valid"}, status_code=422)



@app.middleware("http")
async def secure_headers(request: Request, call_next):
    try:
        if request.method == "POST" and request.url.path.endswith("/review"):
            declared = request.headers.get("content-length", "0")
            if declared.isdigit() and int(declared) > settings.MAX_JSON_BYTES:
                response = JSONResponse({"detail": "Ukuran keputusan review terlalu besar"}, status_code=413)
            else:
                response = await call_next(request)
        else:
            response = await call_next(request)
    except HTTPException:
        raise
    except Exception as exc:
        # Jangan log exc / body / URL / hostname file. Kelas exception dan request ID saja.
        incident = uuid.uuid4().hex[:12]
        log.error("unhandled request_id=%s error_type=%s", incident, type(exc).__name__)
        response = JSONResponse({"detail": "Kesalahan internal", "incident": incident}, status_code=500)
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; "
        "connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(Path(__file__).parent / "static" / "index.html", media_type="text/html")


@app.get("/static/app.js", include_in_schema=False)
async def app_js():
    return FileResponse(Path(__file__).parent / "static" / "app.js", media_type="text/javascript")


@app.get("/static/styles.css", include_in_schema=False)
async def styles():
    return FileResponse(Path(__file__).parent / "static" / "styles.css", media_type="text/css")


@app.get("/api/health")
async def health(r: aioredis.Redis = Depends(get_redis)):
    await r.ping()
    workers = [name async for name in r.scan_iter(match="worker_ready:*")]
    return {"ok": True, "redis": "connected", "warm_workers": len(workers)}


@app.get("/api/categories")
async def categories(user: dict = Depends(get_current_user)):
    import pii_core as core
    return {"categories": core.CATEGORY_INFO}


# Lua atomik: batas dokumen global+per editor. Expiry pada zset, slot dibuang saat file terhapus.
RESERVE = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[3]) then return 1 end
if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[4]) then return 2 end
redis.call('ZADD', KEYS[1], ARGV[2], ARGV[5])
redis.call('ZADD', KEYS[2], ARGV[2], ARGV[5])
redis.call('EXPIRE', KEYS[1], ARGV[6])
redis.call('EXPIRE', KEYS[2], ARGV[6])
return 0
"""


def owner_slot(email: str) -> str:
    return "user_active_docs:" + hashlib.sha256(email.encode()).hexdigest()


async def free_slot(r, doc_id, email):
    await r.zrem("active_docs", doc_id)
    await r.zrem(owner_slot(email), doc_id)

async def cleanup_other_docs(r: aioredis.Redis, current_doc_id: str, email: str):
    other_ids = await r.zrange(owner_slot(email), 0, -1)
    for d in other_ids:
        if d == current_doc_id:
            continue
        state = await r.hgetall(f"doc:{d}")
        if state.get("status") in {"redacting", "processing", "downloading"}:
            continue
        lock = r.lock(f"doc_lock:{d}", timeout=15, blocking_timeout=0.5)
        acquired = await lock.acquire(blocking=True)
        if not acquired:
            continue
        try:
            latest_state = await r.hgetall(f"doc:{d}")
            if latest_state.get("status") in {"redacting", "processing", "downloading"}:
                continue

            def _sync_clean(doc_target=d):
                from redis import Redis
                conn = Redis.from_url(settings.REDIS_URL, decode_responses=True)
                try:
                    cleanup_document(conn, doc_target, force=True)
                finally:
                    conn.close()

            await asyncio.to_thread(_sync_clean)
            await free_slot(r, d, email)
        finally:
            try:
                await lock.release()
            except Exception:
                pass

MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def _validate_name(filename: str):
    # Hanya ekstensi yang digunakan untuk pemrosesan, jangan mengembalikan path asli.
    name = str(filename or "").replace("\\", "/").split("/")[-1]
    ext = Path(name.lower()).suffix
    if ext not in {".pdf", ".txt", ".docx", ".xlsx", ".jpg", ".jpeg", ".png"}:
        raise HTTPException(415, "Format yang didukung: PDF, TXT, DOCX, XLSX, PNG, JPG")
    return name[:150], ext


@app.post("/api/docs/upload", status_code=202)
async def upload(file: UploadFile = File(...), user: dict = Depends(protect_mutation),
                 r: aioredis.Redis = Depends(get_redis)):
    filename, ext = _validate_name(file.filename)
    now = int(time.time())
    expiry = now + settings.DOC_TTL
    doc_id = uuid.uuid4().hex
    slot = owner_slot(user["email"])
    limit = await r.eval(RESERVE, 2, "active_docs", slot, now, expiry,
                         settings.MAX_ACTIVE_DOCS, settings.MAX_USER_DOCS, doc_id, settings.DOC_TTL + 600)
    if limit:
        raise HTTPException(429, "Antrean penuh atau batas dokumen akun tercapai")
    created = False
    try:
        folder = prepare_doc_dir(doc_id)
        created = True
        # UploadFile menyimpan file besar pada spool di disk; tidak read-all ke RAM API.
        fd = os.open(folder / "input.bin", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        size = 0
        try:
            with os.fdopen(fd, "wb") as stream:
                while chunk := await file.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_UPLOAD_BYTES:
                        raise HTTPException(413, "Maksimum 50 MiB per berkas")
                    await asyncio.to_thread(stream.write, chunk)
        finally:
            await file.close()
        if size < 1:
            raise HTTPException(400, "Berkas kosong")
        # Magic-number ringan; pemeriksaan halaman / zip bomb di worker.
        with (folder / "input.bin").open("rb") as fh:
            header = fh.read(8)
        if ext == ".pdf" and not header.startswith(b"%PDF-"):
            raise HTTPException(415, "PDF tidak valid")
        if ext in {".docx", ".xlsx"} and not header.startswith(b"PK"):
            raise HTTPException(415, "Office ZIP tidak valid")
        if ext == ".png" and not header.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(415, "PNG tidak valid")
        if ext in {".jpg", ".jpeg"} and not header.startswith(b"\xff\xd8\xff"):
            raise HTTPException(415, "JPEG tidak valid")
        await r.hset(f"doc:{doc_id}", mapping={
            "owner_email": user["email"], "filename": filename,
            "status": "queued", "stage": "queued", "progress": 0,
            "created_at": now, "expires_at": expiry, "total_pages": 0,
            "revision": 0, "error_code": "",
        })
        await r.expire(f"doc:{doc_id}", settings.DOC_TTL + 600)
        await r.zadd("doc_expirations", {doc_id: expiry})
        # Task hanya membawa ID, file bersama di volume privat.
        from worker import celery_app
        await asyncio.to_thread(
            celery_app.send_task, "worker.process_document", args=[doc_id], queue=settings.QUEUE,
            task_id="analyze_" + doc_id)
        return {"doc_id": doc_id, "status": "queued", "expires_at": expiry}
    except HTTPException:
        raise
    except Exception as exc:
        log.error("upload failure doc=%s type=%s", doc_id, type(exc).__name__)
        raise HTTPException(503, "Unggah belum dapat diproses") from None
    finally:
        # Pertahankan hanya bila ada metadata + job. Jika exception sesudah metadata
        # terbentuk tetapi enqueue gagal, hapus juga.
        from sys import exc_info
        if exc_info()[0] is not None:
            if created:
                remove_doc_files(doc_id)
            await r.delete(f"doc:{doc_id}")
            await r.zrem("doc_expirations", doc_id)
            await free_slot(r, doc_id, user["email"])

@app.get("/api/docs/{doc_id}/status")
async def status(doc_id: str, doc: dict = Depends(verify_doc_owner)):
    return {"doc_id": doc_id, "status": doc["status"], "stage": doc.get("stage", ""),
            "progress": int(doc.get("progress", 0)), "total_pages": int(doc.get("total_pages", 0)),
            "error_code": doc.get("error_code", ""), "expires_at": int(doc["expires_at"])}


@app.get("/api/docs/{doc_id}/meta")
async def meta(doc_id: str, doc: dict = Depends(verify_doc_owner)):
    if doc["status"] not in ("ready", "completed"):
        raise HTTPException(409, "Dokumen belum siap ditinjau")
    try:
        state, preview = await asyncio.gather(
            asyncio.to_thread(load_analysis, doc_id),
            asyncio.to_thread(read_json, document_dir(doc_id) / "preview_meta.json"))
    except FileNotFoundError:
        raise HTTPException(410, "Data dokumen tidak tersedia")
    return {"doc_id": doc_id, "status": doc["status"], "format": state["format"],
            "total_pages": int(doc.get("total_pages", 0)), "preview_kind": preview["kind"],
            "page_dims": preview["dims"], "entities": state["entities"],
            "included": state["included"], "revision": state["revision"],
            "timings": state.get("timings", {})}


@app.get("/api/docs/{doc_id}/pages")
async def pages(doc_id: str, start: int = Query(0, ge=0), limit: int = Query(6, ge=1, le=12),
                doc: dict = Depends(verify_doc_owner)):
    if doc["status"] not in ("ready", "completed"):
        raise HTTPException(409, "Dokumen belum siap")
    count = int(doc.get("total_pages", 0))
    end = min(start + limit, count)
    return {"doc_id": doc_id, "start": start, "end": end, "total_pages": count,
            "pages": [{"page": p, "url": f"/api/docs/{doc_id}/page-image/{p}"} for p in range(start, end)]}


@app.get("/api/docs/{doc_id}/page-image/{page_num}")
async def page_image(doc_id: str, page_num: int, doc: dict = Depends(verify_doc_owner)):
    if doc["status"] not in ("ready", "completed"):
        raise HTTPException(409, "Dokumen belum siap")
    if page_num < 0 or page_num >= int(doc.get("total_pages", 0)):
        raise HTTPException(404, "Halaman tidak ditemukan")
    image = document_dir(doc_id) / "previews" / f"page_{page_num:04d}.jpg"
    if not image.is_file():
        raise HTTPException(404, "Pratinjau tidak tersedia")
    return FileResponse(image, media_type="image/jpeg")


@app.get("/api/docs/{doc_id}/text-preview")
async def text_preview(doc_id: str, offset: int = Query(0, ge=0), limit: int = Query(8000, ge=1, le=12000),
                       doc: dict = Depends(verify_doc_owner)):
    if doc["status"] not in ("ready", "completed"):
        raise HTTPException(409, "Dokumen belum siap")
    state = await asyncio.to_thread(load_analysis, doc_id)
    if state["format"] in ("pdf", "image"):
        raise HTTPException(400, "Dokumen menggunakan pratinjau gambar")
    text = state["document"]["text"]
    return {"offset": offset, "total_chars": len(text), "text": text[offset: offset + limit]}


class ManualItem(BaseModel):
    text: str = Field(min_length=2, max_length=300)
    category: str


class ReviewBody(BaseModel):
    decisions: dict[str, Literal["accepted", "rejected", "pending"]] = Field(default_factory=dict)
    manual: list[ManualItem] = Field(default_factory=list, max_length=15)
    included: list[str] | None = None
    revision: int = Field(ge=0)


@app.post("/api/docs/{doc_id}/review")
async def review(doc_id: str, body: ReviewBody, request: Request,
                 user: dict = Depends(protect_mutation), r: aioredis.Redis = Depends(get_redis)):
    doc = await verify_doc_owner(doc_id, user, r)
    lock = r.lock(f"doc_lock:{doc_id}", timeout=30, blocking_timeout=3)
    try:
        async with lock:
            latest = await r.hgetall(f"doc:{doc_id}")
            if latest.get("status") != "ready":
                raise HTTPException(409, "Dokumen tidak dalam tahap review")
            state = await asyncio.to_thread(load_analysis, doc_id)
            if int(state["revision"]) != body.revision:
                raise HTTPException(409, "Review berubah. Muat ulang metadata terbaru")
            import pii_core as core
            extracted, ents = await asyncio.to_thread(reconstruct, state)
            known = {e.id: e for e in ents}
            for eid, decision in body.decisions.items():
                if eid not in known:
                    raise HTTPException(422, "Entity ID tidak dikenal")
                known[eid].status = decision
            if body.included is not None:
                unknown = set(body.included) - set(core.CATEGORIES)
                if unknown:
                    raise HTTPException(422, "Kategori PII tidak dikenal")
                state["included"] = sorted(set(body.included))
            added = 0
            for item in body.manual:
                if item.category not in core.CATEGORIES:
                    raise HTTPException(422, "Kategori manual tidak dikenal")
                # Hanya editor pemilik yang dapat menambahkan manual, tanpa logging PII.
                candidates = await asyncio.to_thread(core.add_manual_entities, extracted, item.text.strip(), item.category)
                positions = {(x.category, x.start, x.end) for x in known.values()}
                for e in candidates:
                    if (e.category, e.start, e.end) not in positions:
                        if len(known) >= 5000:
                            raise HTTPException(422, "Batas jumlah temuan dalam dokumen tercapai")
                        e.status = "accepted"
                        known[e.id] = e
                        positions.add((e.category, e.start, e.end))
                        added += 1
            state["entities"] = [e.to_dict() for e in known.values()]
            state["revision"] += 1
            await asyncio.to_thread(atomic_json, document_dir(doc_id) / "analysis.json", state)
            await r.hset(f"doc:{doc_id}", mapping={"revision": state["revision"], "stage": "ready_for_review", "error_code": ""})
            return {"entities": state["entities"], "included": state["included"],
                    "revision": state["revision"], "added": added}
    except HTTPException:
        raise
    except Exception as exc:
        log.error("review error doc=%s type=%s", doc_id, type(exc).__name__)
        raise HTTPException(503, "Review belum dapat disimpan") from None


@app.post("/api/docs/{doc_id}/redact", status_code=202)
async def redact(doc_id: str, user: dict = Depends(protect_mutation),
                 r: aioredis.Redis = Depends(get_redis)):
    await verify_doc_owner(doc_id, user, r)
    async with r.lock(f"doc_lock:{doc_id}", timeout=30, blocking_timeout=3):
        rec = await r.hgetall(f"doc:{doc_id}")
        if rec.get("status") != "ready":
            raise HTTPException(409, "Dokumen tidak dalam tahap review")
        revision = int(rec["revision"])
        await r.hset(f"doc:{doc_id}", mapping={"status": "redacting", "stage": "queued_redaction", "progress": 0})
        try:
            from worker import celery_app
            await asyncio.to_thread(
                celery_app.send_task, "worker.redact_document", args=[doc_id, revision], queue=settings.QUEUE,
                task_id="redact_" + doc_id + "_" + str(revision))
        except Exception:
            await r.hset(f"doc:{doc_id}", mapping={"status": "ready", "stage": "enqueue_failed"})
            raise HTTPException(503, "Gagal memasukkan proses redaksi ke antrean") from None
        return {"doc_id": doc_id, "status": "redacting"}


def download_and_cleanup(doc_id: str, email: str):
    # BackgroundTask berjalan setelah FileResponse selesai mengirim payload.
    from redis import Redis
    r = Redis.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        if cleanup_document(r, doc_id):
            r.zrem("active_docs", doc_id)
            r.zrem(owner_slot(email), doc_id)
    finally:
        r.close()

def sanitize_download_filename(raw_filename: str, fmt: str) -> str:
    base = Path(str(raw_filename or "dokumen")).name
    stem = Path(base).stem
    clean_stem = re.sub(r"[^A-Za-z0-9._-]", "_", stem).strip("._")
    if not clean_stem:
        clean_stem = "hasil_redaksi"
    clean_stem = clean_stem[:80]

    raw_ext = str(fmt or "bin").lower().lstrip(".")
    clean_ext = re.sub(r"[^a-z0-9]", "", raw_ext)
    if not clean_ext or len(clean_ext) > 10:
        clean_ext = "bin"

    return f"{clean_stem}_redacted.{clean_ext}"

@app.get("/api/docs/{doc_id}/download")
async def download(doc_id: str, request: Request, user: dict = Depends(get_current_user),
                   r: aioredis.Redis = Depends(get_redis)):
    doc = await verify_doc_owner(doc_id, user, r)
    if request.headers.get("range") or request.headers.get("if-range"):
        raise HTTPException(416, "Unduhan parsial tidak didukung")
    if doc["status"] != "completed":
        raise HTTPException(409, "Redaksi belum selesai")

    doc_dir = document_dir(doc_id).resolve()
    target = (doc_dir / "redacted.bin").resolve()
    verification = (doc_dir / "verification.json").resolve()
    if target.parent != doc_dir or verification.parent != doc_dir:
        raise HTTPException(400, "Jalur berkas tidak valid")
    if not target.is_file() or not verification.is_file():
        raise HTTPException(410, "Berkas tidak tersedia")

    info = read_json(verification)
    if info.get("passed") is not True or info.get("leak_count") != 0 or info.get("ctrl_f_hits") != 0:
        raise HTTPException(422, "Verifikasi redaksi tidak lolos")

    fmt = doc.get("format", "pdf")
    name = sanitize_download_filename(doc["filename"], fmt)
    disposition = f"attachment; filename=\"{name}\"; filename*=UTF-8''{urllib.parse.quote(name)}"

    async with r.lock(f"doc_lock:{doc_id}", timeout=30, blocking_timeout=3):
        latest = await r.hgetall(f"doc:{doc_id}")
        if latest.get("status") != "completed":
            raise HTTPException(409, "Unduhan sudah dimulai atau dokumen dihapus")
        await r.hset(f"doc:{doc_id}", mapping={"status": "downloading", "stage": "downloading"})

    await cleanup_other_docs(r, doc_id, user["email"])
    return FileResponse(target, media_type="application/octet-stream", filename=name,
                        headers={"Content-Disposition": disposition,
                                 "X-PII-Verification": json.dumps(info, separators=(",", ":"))},
                        background=BackgroundTask(download_and_cleanup, doc_id, user["email"]))

@app.delete("/api/docs/{doc_id}")
async def delete(doc_id: str, user: dict = Depends(protect_mutation),
                 r: aioredis.Redis = Depends(get_redis)):
    await verify_doc_owner(doc_id, user, r)
    lock = r.lock(f"doc_lock:{doc_id}", timeout=30, blocking_timeout=1)
    if not await lock.acquire(blocking=False):
        # Dokumen bisa sedang dikerjakan worker. Tandai agar janitor menghapus saat tugas selesai.
        await r.hset(f"doc:{doc_id}", mapping={"expires_at": int(time.time()) - 1})
        await r.zadd("doc_expirations", {doc_id: int(time.time()) - 1})
        return {"deleted": False, "status": "deletion_queued"}
    try:
        from storage import cleanup_document
        # Dalam konteks ini lock kita sendiri sehingga force=True aman.
        from redis import Redis
        def _sync_delete():
            connection = Redis.from_url(settings.REDIS_URL, decode_responses=True)
            try:
                cleanup_document(connection, doc_id, force=True)
            finally:
                connection.close()
        await asyncio.to_thread(_sync_delete)
        await free_slot(r, doc_id, user["email"])
        await cleanup_other_docs(r, doc_id, user["email"])
    finally:
        await lock.release()
    return {"deleted": True}
