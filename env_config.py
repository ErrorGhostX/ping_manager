"""Environment configuration loader with python-dotenv and stdlib fallback."""

import os
from pathlib import Path

try:
    from dotenv import load_dotenv as _dotenv_load
except ImportError:
    _dotenv_load = None

_ENV_PATH = Path(__file__).resolve().parent / ".env"
_LOADED = False


def load_env(env_path: Path = _ENV_PATH) -> None:
    """Load environment variables from the repository's .env file if present."""
    global _LOADED
    if _dotenv_load is not None:
        if env_path.exists():
            _dotenv_load(dotenv_path=env_path, override=False)
        _LOADED = True
        return

    if env_path.exists():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            if key:
                os.environ.setdefault(key, val)
    _LOADED = True


def get_env(key: str, default: str = "") -> str:
    """Return environment variable value after ensuring .env is loaded."""
    if not _LOADED:
        load_env()
    return os.environ.get(key, default)


load_env()
