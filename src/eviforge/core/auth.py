from __future__ import annotations

import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Optional
from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi.security import OAuth2PasswordBearer
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from pydantic import BaseModel

from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.db import get_setting, utcnow
from eviforge.core.models import SignIn, User

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
USERNAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,48}[a-zA-Z0-9]")
SHORTEST_PASSWORD = 12
LONGEST_PASSWORD = 4096
ROLES = {"admin": "does everything", "analyst": "works on cases", "viewer": "only reads"}

# These were printed in earlier versions of this repository, so everyone knows them.
PUBLIC_KEYS = {"eviforge-dev-insecure", "change-me-to-a-long-random-secret"}

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token", auto_error=False)

class Token(BaseModel):
    access_token: str
    token_type: str

@lru_cache
def _own_key(key_file: Path) -> str:
    key_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        handle = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(secrets.token_urlsafe(48))
    key = key_file.read_text(encoding="utf-8").strip()
    if len(key) < 32:
        raise RuntimeError(f"{key_file} is damaged. Delete it, or set EVIFORGE_SECRET_KEY.")
    return key


def secret_key() -> str:
    """The key that signs logins: EVIFORGE_SECRET_KEY, or one made for this installation on first use."""
    settings = load_settings()
    configured = os.getenv("EVIFORGE_SECRET_KEY", "").strip()
    if configured and configured not in PUBLIC_KEYS:
        return configured
    return _own_key(settings.data_dir / "secret.key")


def verify_password(plain_password: str, hashed_password: str | None) -> bool:
    """Whether a password fits. None stands for a name that nobody has: it takes just as long, or the time would tell which names exist."""
    if len(plain_password) > LONGEST_PASSWORD:
        return False
    return pwd_context.verify(plain_password, hashed_password) if hashed_password else pwd_context.dummy_verify()

def get_password_hash(password):
    return pwd_context.hash(password)

def sent_by_our_pages(request: Request) -> bool:
    """Whether a request that changes something came from our own pages. Browsers add the cookie to requests from every website.

    Sec-Fetch-Site says where a request comes from, but browsers leave it out over plain HTTP, and there the Origin has to fit.
    X-EviForge is as good: another website may only send such a header after asking us, and we never say yes.
    """
    if request.method in {"GET", "HEAD", "OPTIONS"} or "x-eviforge" in request.headers:
        return True
    host = request.headers.get("host", "").lower()
    return bool(host) and request.headers.get("origin", "").lower().partition("://")[2] == host


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, secret_key(), algorithm=ALGORITHM)
    return encoded_jwt

def begin_sign_in(session: Session, user: User, lasts: timedelta) -> str:
    """The token for a new sign-in."""
    session.query(SignIn).filter(SignIn.expires < utcnow()).delete()
    row = SignIn(user_id=user.id, expires=utcnow() + lasts)
    session.add(row)
    session.commit()
    return create_access_token({"sub": user.username, "sid": row.id}, lasts)


def end_sign_in(session: Session, request: Request) -> None:
    session.query(SignIn).filter_by(id=request.state.sign_in).delete()
    session.commit()


def get_current_user(request: Request, token: str | None = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not token:
        cookie_token = request.cookies.get("access_token")
        if cookie_token:
            if not sent_by_our_pages(request):
                raise HTTPException(403, "This request came from another website" if "origin" in request.headers else "A change that is signed in by cookie needs the header X-EviForge: 1")
            token = cookie_token[7:] if cookie_token.startswith("Bearer ") else cookie_token
    if not token:
        raise credentials_exception
    try:
        payload = jwt.decode(token, secret_key(), algorithms=[ALGORITHM])
    except JWTError:
        raise credentials_exception

    settings = load_settings()
    SessionLocal = create_session_factory(settings.database_url)
    with SessionLocal() as session:
        user = session.query(User).join(SignIn, SignIn.user_id == User.id).filter(SignIn.id == payload.get("sid"), User.username == payload.get("sub")).first()
        if user is None:
            raise credentials_exception
        request.state.sign_in = payload["sid"]
        return user

def get_current_active_user(current_user: User = Depends(get_current_user)):
    if not current_user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user

def get_admin_user(current_user: User = Depends(get_current_active_user)):
    if current_user.role != "admin":
         raise HTTPException(status_code=403, detail="Admin privileges required")
    return current_user


def require_roles(*roles: str):
    """RBAC guard. Usage: `Depends(require_roles("admin", "analyst"))`."""

    def _dep(current_user: User = Depends(get_current_active_user)) -> User:
        if current_user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient role")
        return current_user

    return _dep

async def ack_dependency():
    """
    Dependency to enforce legal acknowledgement.
    Blocks access until the user explicitly acknowledges the required text.
    """
    settings = load_settings()
    SessionLocal = create_session_factory(settings.database_url)
    with SessionLocal() as session:
        ack = get_setting(session, "authorization_ack")
        if not ack:
            raise HTTPException(
                status_code=428,
                detail={"error": "authorization_required", "ack_text": ACK_TEXT},
            )


_code_of_this_run: str | None = None


def setup_code() -> str | None:
    """What opens /web/setup while nobody has an account: EVIFORGE_SETUP_TOKEN, or a code that only the memory of this server knows."""
    return os.getenv("EVIFORGE_SETUP_TOKEN", "").strip() or _code_of_this_run


def forget_setup_code() -> None:
    global _code_of_this_run
    _code_of_this_run = None


def _offer_setup() -> None:
    """Tell whoever started the server how to make the first account."""
    global _code_of_this_run
    page, more = f"{load_settings().address}/web/setup", ""
    if os.getenv("EVIFORGE_SETUP_TOKEN", "").strip():
        more = " with the setup code from EVIFORGE_SETUP_TOKEN"
    elif os.getenv("EVIFORGE_SETUP_ENABLED", "0") != "1":
        _code_of_this_run = secrets.token_urlsafe(24)
        page += f"?token={_code_of_this_run}"
    print(f"First start. Create your account here{more}: {page}", file=sys.stderr, flush=True)


def new_user(session: Session, name: str, password: str, role: str) -> User:
    """Add an account. A ValueError says in plain words what is wrong with it. The caller commits."""
    if role not in ROLES:
        raise ValueError(f"There is no role {role!r}. Choose one of {', '.join(ROLES)}")
    if not USERNAME_RE.fullmatch(name):
        raise ValueError("Invalid username (use 3-50 chars: letters, digits, . _ -)")
    user = User(username=name, hashed_password=hash_new(password), role=role, is_active=True)
    session.add(user)
    return user


def hash_new(password: str) -> str:
    if len(password) < SHORTEST_PASSWORD:
        raise ValueError(f"Password too short (min {SHORTEST_PASSWORD} chars)")
    if len(password) > LONGEST_PASSWORD:
        raise ValueError(f"Password too long (max {LONGEST_PASSWORD} chars)")
    return get_password_hash(password)


def ensure_bootstrap_admin(session: Session) -> None:
    """Make sure that somebody can sign in.

    With EVIFORGE_ADMIN_PASSWORD that is the account EVIFORGE_ADMIN_USERNAME (admin), which is made or repaired at every start.
    Without it, and as long as there is no account at all, the server prints the address where the first one is made.
    """
    forget_setup_code()
    username = os.getenv("EVIFORGE_ADMIN_USERNAME", "").strip() or "admin"
    password = os.getenv("EVIFORGE_ADMIN_PASSWORD")
    nobody = session.query(User).count() == 0

    if nobody and password:
        session.add(User(username=username, hashed_password=get_password_hash(password), role="admin", is_active=True))
        session.commit()
    elif nobody:
        if not (os.getenv("VERCEL") == "1" or os.getenv("VERCEL_ENV")):
            _offer_setup()
    elif password and os.getenv("EVIFORGE_ENFORCE_ENV_ADMIN", "1") == "1":
        user = session.query(User).filter_by(username=username).first()
        if user:
            user.role, user.is_active = "admin", True
            if not _fits(password, user.hashed_password):
                user.hashed_password = get_password_hash(password)
            session.commit()


def _fits(password: str, known: str) -> bool:
    try:
        return verify_password(password, known)
    except (TypeError, ValueError):
        return False
