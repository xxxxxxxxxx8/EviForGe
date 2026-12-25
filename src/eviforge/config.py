from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path


ACK_TEXT = "I confirm I have legal authorization to process this evidence."


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    vault_dir: Path
    database_url: str
    redis_url: str
    bind_host: str
    bind_port: int

    @property
    def address(self) -> str:
        """Where a browser on this computer finds the server."""
        host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(self.bind_host, self.bind_host)
        return f"http://[{host}]:{self.bind_port}" if ":" in host else f"http://{host}:{self.bind_port}"


def _running_on_vercel() -> bool:
    return os.getenv("VERCEL") == "1" or bool(os.getenv("VERCEL_ENV"))


def _load_dotenv() -> None:
    """
    Lightweight `.env` loader for local/dev workflows.
    Existing process env vars always win.
    """
    env_path = Path(".env")
    if not env_path.exists() or not env_path.is_file():
        return

    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except Exception:
        return

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key or key in os.environ:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if value:
            os.environ[key] = value


NUMBERS = ("JOB_MAX_MB", "JOB_TIMEOUT_SECONDS", "LOGIN_RATE_LIMIT", "LOGIN_RATE_WINDOW_SECONDS", "MAX_ARTIFACT_PREVIEW_BYTES", "MAX_UPLOAD_BYTES")


def _check_numbers() -> None:
    """Better no start at all than one after which nobody can sign in, or without the limit that somebody relies on."""
    for name in (f"EVIFORGE_{word}" for word in NUMBERS):
        chosen = os.getenv(name, "").strip()
        if not chosen:
            os.environ.pop(name, None)
            continue
        try:
            int(chosen)
        except ValueError:
            raise ValueError(f"{name} has to be a whole number, not {chosen!r}") from None


def _port() -> int:
    chosen = os.getenv("EVIFORGE_BIND_PORT", "").strip() or "8000"
    if not chosen.isdecimal() or not 0 < int(chosen) < 65536:
        raise ValueError(f"EVIFORGE_BIND_PORT has to be a number from 1 to 65535, not {chosen!r}")
    return int(chosen)


def _folder(name: str, default: str | Path) -> Path:
    return Path(os.getenv(name) or default).expanduser().resolve()


def load_settings() -> Settings:
    _load_dotenv()
    _check_numbers()

    data_dir = _folder("EVIFORGE_DATA_DIR", "/tmp/eviforge" if _running_on_vercel() else "./.eviforge")
    return Settings(
        data_dir=data_dir,
        vault_dir=_folder("EVIFORGE_VAULT_DIR", data_dir / "vault"),
        database_url=os.getenv("EVIFORGE_DATABASE_URL") or f"sqlite:///{(data_dir / 'eviforge.db').as_posix()}",
        # Empty means that there is no Redis. Only a name that somebody chose is worth asking the network about.
        redis_url=os.getenv("EVIFORGE_REDIS_URL", "").strip(),
        bind_host=os.getenv("EVIFORGE_BIND_HOST") or "127.0.0.1",
        bind_port=_port(),
    )
