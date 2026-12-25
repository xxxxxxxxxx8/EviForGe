import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from redis import Redis

from eviforge.core.auth import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    Token,
    create_access_token,
    forget_setup_code,
    get_current_active_user,
    new_user,
    setup_code,
    verify_password,
)
from eviforge.core.db import create_session_factory, get_setting, set_setting
from eviforge.core.models import User
from eviforge.core.audit import audit_from_user
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core import audit

router = APIRouter(prefix="/auth", tags=["auth"])

_MEM_RATE_LIMIT: dict[str, tuple[int, float]] = {}
_FIRST_ACCOUNT = Lock()


def _client_ip(request: Request) -> str:
    trust_proxy = os.getenv("EVIFORGE_TRUST_PROXY", "0") == "1"
    if trust_proxy:
        fwd = request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _enforce_login_rate_limit(request: Request, *, redis_url: str) -> None:
    """
    Basic brute-force protection for /auth/token.

    Uses Redis when available; falls back to in-memory counters for local dev.
    """
    limit = int(os.getenv("EVIFORGE_LOGIN_RATE_LIMIT", "25"))
    window = int(os.getenv("EVIFORGE_LOGIN_RATE_WINDOW_SECONDS", "300"))
    if limit <= 0 or window <= 0:
        return

    ip = _client_ip(request)
    bucket = int(time.time()) // window
    key = f"eviforge:ratelimit:login:{ip}:{bucket}"

    try:
        r = Redis.from_url(redis_url, socket_connect_timeout=1, socket_timeout=1)
        n = int(r.incr(key))
        if n == 1:
            r.expire(key, window)
        if n > limit:
            raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.")
        return
    except HTTPException:
        raise
    except Exception:
        # Fallback: in-memory per-process.
        now = time.time()
        for old in [name for name, (_, expires) in list(_MEM_RATE_LIMIT.items()) if now > expires]:
            _MEM_RATE_LIMIT.pop(old, None)
        count, expires = _MEM_RATE_LIMIT.get(key, (0, now + window))
        count += 1
        _MEM_RATE_LIMIT[key] = (count, expires)
        if count > limit:
            raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.")

def _setup_enabled() -> bool:
    return os.getenv("EVIFORGE_SETUP_ENABLED", "0") == "1"


def _bootstrap_hint(*, remote_bootstrap_enabled: bool) -> str:
    if remote_bootstrap_enabled:
        return "Nobody has an account yet. Open the address that EviForge printed when it started, or set EVIFORGE_ADMIN_PASSWORD and start it again."
    return "Nobody has an account yet. Set EVIFORGE_ADMIN_PASSWORD, or EVIFORGE_SETUP_TOKEN for /web/setup, and start EviForge again."


def _code_in(text: str | None) -> str:
    """The setup code, also when somebody pastes the whole address that it came in."""
    return (text or "").strip().rsplit("token=", 1)[-1]


def _count_accounts(request: Request, session) -> int:
    """An account can also come from the command line, so the pages have to hear about it."""
    number = session.query(User).count()
    request.app.state.setup_required = number == 0
    return number


class AckRequest(BaseModel):
    text: str
    actor: str = "local"

class BootstrapRequest(BaseModel):
    username: str = "admin"
    password: str
    setup_token: str | None = None


@router.get("/bootstrap/status")
def bootstrap_status(request: Request):
    remote_bootstrap_enabled = setup_code() is not None
    settings = load_settings()
    SessionLocal = create_session_factory(settings.database_url)
    with SessionLocal() as session:
        count = _count_accounts(request, session)
    return {
        "setup_required": count == 0,
        "setup_enabled": _setup_enabled(),
        "remote_bootstrap_enabled": remote_bootstrap_enabled,
        "setup_token_required": remote_bootstrap_enabled and not _setup_enabled(),
        "hint": _bootstrap_hint(remote_bootstrap_enabled=remote_bootstrap_enabled),
    }


@router.post("/bootstrap")
def bootstrap_admin(request: Request, req: BootstrapRequest):
    """
    Create the first admin user. It takes the setup code: the one from EVIFORGE_SETUP_TOKEN,
    or else the one that the server printed when it started. EVIFORGE_SETUP_ENABLED=1 asks for none.
    """
    settings = load_settings()
    SessionLocal = create_session_factory(settings.database_url)
    with _FIRST_ACCOUNT, SessionLocal() as session:
        if _count_accounts(request, session):
            raise HTTPException(status_code=409, detail="There is an account already. Sign in with it")

        _enforce_login_rate_limit(request, redis_url=settings.redis_url)
        if not _setup_enabled():
            expected = setup_code()
            if not expected:
                raise HTTPException(status_code=403, detail={"error": "setup_disabled", "hint": _bootstrap_hint(remote_bootstrap_enabled=False)})
            if not secrets.compare_digest(_code_in(req.setup_token).encode("utf-8", "replace"), expected.encode("utf-8", "replace")):
                hint = "This setup code does not fit. Take the address that EviForge printed when it started this time."
                raise HTTPException(status_code=403, detail={"error": "invalid_setup_token", "hint": hint})

        username = req.username.strip() or "admin"
        try:
            user = new_user(session, username, req.password, "admin")
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        session.commit()
        try:
            audit_from_user(session, action="auth.bootstrap", user=user, request=request, details={"note": "First admin user created via bootstrap endpoint"})
            session.commit()
        except Exception:
            pass

    forget_setup_code()
    request.app.state.setup_required = False
    return {"ok": True, "username": username, "role": "admin"}


@router.get("/ack/status")
def ack_status():
    settings = load_settings()
    SessionLocal = create_session_factory(settings.database_url)
    with SessionLocal() as session:
        ack = get_setting(session, "authorization_ack")
        return {"acknowledged": ack is not None, "required_text": ACK_TEXT}


@router.post("/ack")
def ack(req: AckRequest):
    if req.text.strip() != ACK_TEXT:
        raise HTTPException(status_code=400, detail={"error": "ack_text_mismatch", "required_text": ACK_TEXT})

    settings = load_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    SessionLocal = create_session_factory(settings.database_url)
    with SessionLocal() as session:
        set_setting(session, "authorization_ack", {"text": req.text, "actor": req.actor, "ts": datetime.now(timezone.utc).isoformat()})

    (settings.data_dir / "authorization.txt").write_text(req.text + "\n", encoding="utf-8")
    return {"acknowledged": True}

@router.post("/token", response_model=Token)
def login_for_access_token(
    request: Request,
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()]
):
    settings = load_settings()
    _enforce_login_rate_limit(request, redis_url=settings.redis_url)
    SessionLocal = create_session_factory(settings.database_url)
    
    with SessionLocal() as session:
        if _count_accounts(request, session) == 0:
            remote_bootstrap_enabled = setup_code() is not None
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "setup_required",
                    "hint": _bootstrap_hint(remote_bootstrap_enabled=remote_bootstrap_enabled),
                },
            )

        user = session.query(User).filter(User.username == form_data.username).first()
        
        if not verify_password(form_data.password, user.hashed_password if user else None):
            # An unknown name is not kept, because people also type their password there by mistake.
            action, details = ("auth.refused", {"username": user.username}) if user else ("auth.unknown", {})
            audit.write_audit_log(session, action=action, actor="somebody", request=request, details=details)
            session.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )

        try:
            audit_from_user(
                session,
                action="auth.login",
                user=user,
                request=request,
                details={},
            )
            session.commit()
        except Exception:
            pass
            
        access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        access_token = create_access_token(
            data={"sub": user.username}, expires_delta=access_token_expires
        )
        
        # Also set cookie for Admin UI access
        response = JSONResponse(content={"access_token": access_token, "token_type": "bearer"})
        cookie_secure = os.getenv("EVIFORGE_COOKIE_SECURE", "0") == "1"
        cookie_samesite = os.getenv("EVIFORGE_COOKIE_SAMESITE", "lax")
        response.set_cookie(
            key="access_token",
            value=f"Bearer {access_token}",
            httponly=True,
            secure=cookie_secure,
            samesite=cookie_samesite,
            max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            path="/",
        )
        return response

@router.get("/me", response_model=dict)
async def read_users_me(current_user: User = Depends(get_current_active_user)):
    return {
        "username": current_user.username,
        "role": current_user.role,
        "active": current_user.is_active
    }


@router.post("/logout")
def logout(request: Request, current_user: User = Depends(get_current_active_user)):
    settings = load_settings()
    SessionLocal = create_session_factory(settings.database_url)
    try:
        with SessionLocal() as session:
            audit_from_user(
                session,
                action="auth.logout",
                user=current_user,
                request=request,
                details={},
            )
            session.commit()
    except Exception:
        pass

    response = JSONResponse(content={"ok": True})
    response.delete_cookie("access_token", path="/")
    return response
