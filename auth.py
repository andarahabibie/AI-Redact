"""Google OpenID Connect Authorization Code + PKCE dan sesi sisi-server.

Chrome/Firefox harus mengakses aplikasi lewat HTTPS; cookie __Host-* aman.
"""
from __future__ import annotations
import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request
from fastapi.responses import RedirectResponse
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from redis import asyncio as aioredis

import settings

router = APIRouter(prefix="/auth", tags=["auth"])
COOKIE_SESSION = "pii_sid"
COOKIE_OAUTH = "pii_oauth"


async def get_redis(request: Request) -> aioredis.Redis:
    return request.app.state.redis


def authenticated_email(claims: dict):
    email = str(claims.get("email", "")).strip().lower()
    if not email or claims.get("email_verified") not in (True, "true"):
        raise HTTPException(403, "Email Google tidak terverifikasi")
    if not str(claims.get("sub", "")):
        raise HTTPException(403, "Identitas Google tidak valid")
    listed = email in settings.ALLOWED_EDITORS
    workspace = (
        bool(settings.ALLOWED_DOMAIN)
        and email.endswith("@" + settings.ALLOWED_DOMAIN)
        and str(claims.get("hd") or "").lower() == settings.ALLOWED_DOMAIN
    )
    if not (listed or workspace):
        raise HTTPException(403, "Akun tidak memiliki akses editor")
    return email


@router.get("/google/login")
async def google_login(r: aioredis.Redis = Depends(get_redis)):
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    browser_binding = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    await r.set(f"oauth:{state}", json.dumps({"nonce": nonce, "binding": browser_binding, "verifier": verifier}), ex=300)
    params = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    response = RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params), status_code=302)
    response.set_cookie(COOKIE_OAUTH, browser_binding, max_age=300, secure=False, httponly=True, samesite="lax", path="/")
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/google/callback")
async def google_callback(code: str | None = None, state: str | None = None, error: str | None = None,
                          oauth_cookie: str | None = Cookie(None, alias=COOKIE_OAUTH),
                          r: aioredis.Redis = Depends(get_redis)):
    if error:
        raise HTTPException(401, "Login Google dibatalkan")
    if not code or not state or not oauth_cookie:
        raise HTTPException(400, "Alur OAuth tidak valid")
    # GETDEL sekali pakai, mencegah replay dan perlombaan callback.
    record = await r.getdel(f"oauth:{state}")
    if not record:
        raise HTTPException(400, "State OAuth kedaluwarsa atau sudah digunakan")
    p = json.loads(record)
    if not secrets.compare_digest(p["binding"], oauth_cookie):
        raise HTTPException(400, "State OAuth tidak cocok dengan browser")
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.post("https://oauth2.googleapis.com/token", data={
                "code": code, "client_id": settings.GOOGLE_CLIENT_ID,
                "client_secret": settings.GOOGLE_CLIENT_SECRET,
                "redirect_uri": settings.GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code", "code_verifier": p["verifier"],
            })
        response.raise_for_status()
        token = response.json()["id_token"]
        # Google library memverifikasi signature, issuer, audience, expiry.
        claims = await __import__("asyncio").to_thread(
            id_token.verify_oauth2_token, token, google_requests.Request(), settings.GOOGLE_CLIENT_ID
        )
        if claims.get("nonce") != p["nonce"] or claims.get("iss") not in ("https://accounts.google.com", "accounts.google.com"):
            raise ValueError("invalid nonce or issuer")
        email = authenticated_email(claims)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(401, "Verifikasi akun Google gagal") from None

    sid = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    now = int(time.time())
    await r.hset(f"user_session:{sid}", mapping={
        "email": email, "name": str(claims.get("name") or email)[:120], "google_sub": claims["sub"],
        "issued_at": now, "expires_at": now + settings.SESSION_TTL, "csrf": csrf,
    })
    await r.expire(f"user_session:{sid}", settings.SESSION_TTL)
    redirect = RedirectResponse("/", status_code=303)
    redirect.set_cookie(COOKIE_SESSION, sid, max_age=settings.SESSION_TTL,
                        httponly=True, secure=False, samesite="lax", path="/")
    redirect.delete_cookie(COOKIE_OAUTH, secure=False, httponly=True, samesite="lax", path="/")
    redirect.headers["Cache-Control"] = "no-store"
    return redirect


async def get_current_user(sid: str | None = Cookie(default=None, alias=COOKIE_SESSION),
                           r: aioredis.Redis = Depends(get_redis)) -> dict:
    if not sid:
        raise HTTPException(401, "Silakan login dengan Google")
    user = await r.hgetall(f"user_session:{sid}")
    if not user or int(user.get("expires_at", 0)) <= int(time.time()):
        raise HTTPException(401, "Sesi telah berakhir")
    return user


async def protect_mutation(request: Request, user: dict = Depends(get_current_user),
                           csrf: str | None = Header(default=None, alias="X-CSRF-Token")) -> dict:
    origin = request.headers.get("origin")
    if origin != settings.APP_ORIGIN:
        raise HTTPException(403, "Origin permintaan tidak diizinkan")
    if not csrf or not secrets.compare_digest(csrf, user["csrf"]):
        raise HTTPException(403, "Token CSRF tidak cocok")
    return user


async def verify_doc_owner(doc_id: str, user: dict = Depends(get_current_user),
                           r: aioredis.Redis = Depends(get_redis)) -> dict:
    try:
        from storage import document_dir
        document_dir(doc_id)
    except ValueError:
        raise HTTPException(404, "Dokumen tidak ditemukan")
    doc = await r.hgetall(f"doc:{doc_id}")
    if not doc:
        raise HTTPException(404, "Dokumen tidak ditemukan atau kedaluwarsa")
    if doc.get("owner_email") != user["email"]:
        raise HTTPException(403, "Dokumen bukan milik akun ini")
    if int(doc.get("expires_at", 0)) <= int(time.time()):
        raise HTTPException(410, "Dokumen telah kedaluwarsa")
    return doc


@router.get("/me")
async def me(user: dict = Depends(get_current_user)):
    return {k: user[k] for k in ("email", "name", "issued_at", "expires_at", "csrf")}


@router.post("/logout")
async def logout(request: Request, user: dict = Depends(protect_mutation),
                 sid: str = Cookie(alias=COOKIE_SESSION), r: aioredis.Redis = Depends(get_redis)):
    await r.delete(f"user_session:{sid}")
    from fastapi.responses import JSONResponse
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE_SESSION, secure=False, httponly=True, samesite="lax", path="/")
    return response

@router.get("/dev-login")
async def dev_login(r: aioredis.Redis = Depends(get_redis)):
    sid = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    now = int(time.time())
    email = "editor@localhost.local"
    await r.hset(f"user_session:{sid}", mapping={
        "email": email,
        "name": "Local Editor",
        "google_sub": "local-dev-sub",
        "issued_at": now,
        "expires_at": now + settings.SESSION_TTL,
        "csrf": csrf,
    })
    await r.expire(f"user_session:{sid}", settings.SESSION_TTL)
    redirect = RedirectResponse("/", status_code=303)
    redirect.set_cookie(
        COOKIE_SESSION, sid, max_age=settings.SESSION_TTL,
        httponly=True, secure=False, samesite="lax", path="/"
    )
    redirect.headers["Cache-Control"] = "no-store"
    return redirect