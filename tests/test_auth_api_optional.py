"""Integration unit tests; requires the production requirements + fakeredis.

To run in a full env: pip install -r requirements.txt pytest fakeredis[lua]
"""
import os
import time
import uuid
import pytest

pytest.importorskip("redis")
pytest.importorskip("celery")
pytest.importorskip("google.oauth2.id_token")
fa = pytest.importorskip("fakeredis.aioredis")

os.environ.setdefault("APP_ORIGIN", "https://redaksi.example.go.id")
os.environ.setdefault("GOOGLE_CLIENT_ID", "testing.apps.googleusercontent.com")
os.environ.setdefault("GOOGLE_CLIENT_SECRET", "unit-test-only")
os.environ.setdefault("GOOGLE_REDIRECT_URI", "https://redaksi.example.go.id/auth/google/callback")
os.environ.setdefault("ALLOWED_EDITORS", "editor@example.go.id")

import settings
from auth import authenticated_email, COOKIE_SESSION
from api_server import app
from httpx import ASGITransport, AsyncClient


def test_identity_allowlist_reject_unverified(monkeypatch):
    monkeypatch.setattr(settings, "ALLOWED_EDITORS", frozenset({"editor@example.go.id"}))
    assert authenticated_email({"email": "editor@example.go.id", "email_verified": True, "sub": "abc"}) == "editor@example.go.id"
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as ex:
        authenticated_email({"email": "editor@example.go.id", "email_verified": False, "sub": "abc"})
    assert ex.value.status_code == 403
    with pytest.raises(HTTPException):
        authenticated_email({"email": "not-listed@example.go.id", "email_verified": True, "sub": "abc"})


@pytest.mark.asyncio
async def test_auth_owner_and_csrf_enforcement(monkeypatch):
    # HTTPX ASGITransport tidak menjalankan lifespan; Redis disuntik melalui state.
    redis = fa.FakeRedis(decode_responses=True)
    app.state.redis = redis
    monkeypatch.setattr(settings, "APP_ORIGIN", "https://redaksi.example.go.id")
    now=int(time.time())
    sid='valid-session'
    await redis.hset(f'user_session:{sid}', mapping={
        'email':'editor@example.go.id','name':'Editor', 'issued_at':now,
        'expires_at':now+1000,'csrf':'secret-csrf'
    })
    await redis.expire(f'user_session:{sid}',1000)
    doc=uuid.uuid4().hex
    await redis.hset(f'doc:{doc}',mapping={
        'owner_email':'someone-else@example.go.id', 'status':'ready',
        'expires_at':now+500, 'total_pages':0
    })
    async with AsyncClient(transport=ASGITransport(app=app),base_url='https://redaksi.example.go.id',
                           cookies={COOKIE_SESSION:sid}) as c:
        assert (await c.get(f'/api/docs/{doc}/status')).status_code==403
        assert (await c.delete(f'/api/docs/{doc}',headers={'Origin':settings.APP_ORIGIN,
                                'X-CSRF-Token':'secret-csrf'})).status_code==403
        await redis.hset(f'doc:{doc}',mapping={'owner_email':'editor@example.go.id','status':'queued'})
        assert (await c.get(f'/api/docs/{doc}/status')).status_code==200
        assert (await c.get(f'/api/docs/{doc}/meta')).status_code==409
        assert (await c.delete(f'/api/docs/{doc}',headers={'Origin':settings.APP_ORIGIN})).status_code==403
        assert (await c.post(f'/api/docs/{doc}/redact',headers={'Origin':'https://evil.example',
                'X-CSRF-Token':'secret-csrf'})).status_code==403
    await redis.aclose()
