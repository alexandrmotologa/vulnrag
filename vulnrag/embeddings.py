"""Deterministic 384-dimensional hashed embeddings for CVE advisories."""

from __future__ import annotations

import hashlib
import math
import re

from vulnrag.config import EMBEDDING_DIM

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._/@:-]{1,63}", re.IGNORECASE)
CVE_TOKEN_RE = re.compile(r"(?:cve-\d{4}-\d{4,7}|ghsa-[a-z0-9-]+|avd-[a-z]+-\d{4})", re.IGNORECASE)

STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "with",
        "from",
        "this",
        "into",
        "when",
        "before",
        "after",
        "allows",
        "could",
        "may",
        "can",
        "via",
        "under",
        "over",
        "using",
        "which",
        "where",
        "their",
        "have",
        "been",
        "were",
        "are",
        "was",
        "not",
        "does",
        "affected",
        "version",
        "versions",
    }
)


def _hash_feature(feature: str, seed: int = 0) -> tuple[int, float]:
    digest = hashlib.blake2b(f"{seed}:{feature}".encode(), digest_size=8).digest()
    val = int.from_bytes(digest, "little", signed=False)
    idx = val % EMBEDDING_DIM
    sign = 1.0 if ((val >> 63) == 0) else -1.0
    return idx, sign


def embed_text(text: str, *, boost_terms: list[str] | None = None) -> list[float]:
    """Produce a deterministic L2-normalized 384-dim vector without external models."""
    vec = [0.0] * EMBEDDING_DIM
    normalized = (text or "").lower().strip()
    if not normalized:
        return vec

    tokens = [tok for tok in TOKEN_RE.findall(normalized) if tok not in STOPWORDS]
    if not tokens:
        tokens = [normalized[:32]]

    for tok in tokens:
        weight = 2.6 if CVE_TOKEN_RE.fullmatch(tok) else 1.25
        idx, sign = _hash_feature(f"w:{tok}", seed=1)
        vec[idx] += sign * weight
        # Split scoped/dotted names so "golang.org/x/crypto" also hits "crypto".
        if any(sep in tok for sep in (".", "/", "-", "_", ":")):
            for part in re.split(r"[./_\-:]+", tok):
                if len(part) >= 3 and part not in STOPWORDS:
                    p_idx, p_sign = _hash_feature(f"p:{part}", seed=2)
                    vec[p_idx] += p_sign * 0.85

        # Character 3-grams capture morphological similarity (e.g. traversal / traverse).
        if len(tok) >= 4:
            padded = f"<{tok[:24]}>"
            for i in range(len(padded) - 2):
                gram = padded[i : i + 3]
                g_idx, g_sign = _hash_feature(f"g:{gram}", seed=3)
                vec[g_idx] += g_sign * 0.25

    # Bigrams help symptom queries like "rapid reset", "command injection", "ssrf bypass".
    for i in range(len(tokens) - 1):
        bigram = f"{tokens[i]}_{tokens[i + 1]}"
        b_idx, b_sign = _hash_feature(f"bg:{bigram}", seed=4)
        vec[b_idx] += b_sign * 0.9

    if boost_terms:
        for term in boost_terms:
            clean = term.lower().strip()
            if clean:
                idx, sign = _hash_feature(f"boost:{clean}", seed=5)
                vec[idx] += sign * 2.2

    norm = math.sqrt(sum(v * v for v in vec))
    if norm <= 1e-12:
        return vec
    return [round(v / norm, 6) for v in vec]


def extract_boost_terms(text: str, *, extra: list[str] | None = None, limit: int = 12) -> list[str]:
    """Tokenize free text into deduplicated boost terms matching index-time weighting."""
    terms: list[str] = []
    seen: set[str] = set()
    for raw in list(extra or []) + TOKEN_RE.findall((text or "").lower()):
        clean = raw.strip().lower()
        if not clean or clean in STOPWORDS or len(clean) < 2 or clean in seen:
            continue
        seen.add(clean)
        terms.append(clean)
        if len(terms) >= limit:
            break
    return terms


def format_pgvector(vec: list[float]) -> str:
    """Serialize a float vector into PostgreSQL pgvector literal notation."""
    if len(vec) != EMBEDDING_DIM:
        raise ValueError(f"Expected {EMBEDDING_DIM} dimensions, got {len(vec)}.")
    return "[" + ",".join(f"{x:.6f}" for x in vec) + "]"


def cosine_similarity(a: list[float], b: list[float]) -> float:
    """Compute cosine similarity between two equal-length vectors."""
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))
