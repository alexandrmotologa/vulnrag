"""Runtime configuration, validation bounds, and scoring constants."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()

WORKSPACE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,63}$")
CVE_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|AVD-[A-Z]+-\d{4})\b", re.IGNORECASE)

MAX_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_FINDINGS_PER_SCAN = 500
MAX_FILES_PER_BUNDLE = 100
MAX_FILE_CONTENT_CHARS = 200_000
EMBEDDING_DIM = 384
RRF_K = 60

DEFAULT_EPSS_FALLBACK = 0.05
IMMEDIATE_SCORE_THRESHOLD = 70.0
SCHEDULED_SCORE_THRESHOLD = 40.0

DEFAULT_WORKSPACE_ID = "default-secops"


def normalize_workspace_id(raw: str | None) -> str:
    """Validate and normalize a workspace ID, rejecting unsafe formats."""
    candidate = (raw or "").strip().lower()
    if WORKSPACE_ID_RE.match(candidate):
        return candidate
    raise ValueError(
        "Workspace ID must be 4-64 lowercase alphanumeric characters, hyphens, or underscores."
    )


@dataclass(frozen=True)
class Settings:
    env: str
    storage_mode: str
    sqlite_path: str
    supabase_url: str
    supabase_anon_key: str
    server_secret: str
    gemini_api_key: str
    gemini_model: str
    webhook_url: str
    webhook_hmac_secret: str
    ip_salt: str
    allowed_origins: tuple[str, ...]

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"

    @property
    def supabase_configured(self) -> bool:
        return bool(
            self.supabase_url.startswith("https://")
            and "your-project-ref" not in self.supabase_url
            and self.supabase_anon_key
            and "your-supabase" not in self.supabase_anon_key
        )


def load_settings() -> Settings:
    raw_origins = os.getenv(
        "VULNRAG_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
    )
    origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())
    mode = os.getenv("VULNRAG_STORAGE_MODE", "sqlite").strip().lower()
    if mode not in {"sqlite", "supabase"}:
        mode = "sqlite"
    return Settings(
        env=os.getenv("VULNRAG_ENV", "development").strip().lower(),
        storage_mode=mode,
        sqlite_path=os.getenv("VULNRAG_SQLITE_PATH", ".vulnrag/vulnrag.db").strip(),
        supabase_url=os.getenv("SUPABASE_URL", "").strip().rstrip("/"),
        supabase_anon_key=os.getenv("SUPABASE_ANON_KEY", "").strip(),
        server_secret=os.getenv("VULNRAG_SERVER_SECRET", "").strip(),
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
        webhook_url=os.getenv("VULNRAG_WEBHOOK_URL", "").strip(),
        webhook_hmac_secret=os.getenv("VULNRAG_WEBHOOK_HMAC_SECRET", "").strip(),
        ip_salt=os.getenv("VULNRAG_IP_SALT", "vulnrag-local-salt").strip() or "vulnrag-local-salt",
        allowed_origins=origins,
    )
