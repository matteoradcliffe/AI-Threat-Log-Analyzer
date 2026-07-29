"""Deterministic SQLite FTS5 retrieval for alert enrichment."""

import re
import sqlite3
from collections.abc import Mapping

from database import KnowledgeChunk, search_knowledge_chunks
from mitre_mapping import get_related_techniques


_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9]{2,}")
_STOPWORDS = {
    "after",
    "alert",
    "and",
    "are",
    "for",
    "from",
    "login",
    "the",
    "this",
    "was",
    "were",
    "with",
}


def build_alert_query(alert: Mapping[str, object]) -> str:
    """Build a relevance query from alert evidence and transparent mappings."""
    techniques = get_related_techniques(str(alert.get("alert_type", "")))
    parts = [
        str(alert.get("alert_type", "")).replace("_", " "),
        str(alert.get("title", "")),
        str(alert.get("description", "")),
        str(alert.get("recommendation", "")),
        str(alert.get("username", "")),
        f"{alert.get('event_count', '')} related authentication events",
        "incident response investigation evidence containment authentication SSH",
    ]
    parts.extend(
        f"{mapping['technique_id']} {mapping['name']}" for mapping in techniques
    )
    return " ".join(part for part in parts if part.strip())


def build_fts_query(query: str) -> str:
    """Convert user or alert text into a safe parameterized FTS expression."""
    seen: set[str] = set()
    tokens: list[str] = []
    for match in _TOKEN_PATTERN.finditer(query):
        token = match.group(0).lower()
        if token in _STOPWORDS or token in seen:
            continue
        seen.add(token)
        tokens.append(token)
    return " OR ".join(f'"{token}"' for token in tokens[:40])


def search_knowledge(
    connection: sqlite3.Connection,
    query: str,
    top_k: int = 5,
) -> list[KnowledgeChunk]:
    """Return ranked local excerpts without network access."""
    if not 1 <= top_k <= 20:
        raise ValueError("top_k must be between 1 and 20")
    fts_query = build_fts_query(query)
    if not fts_query:
        return []
    return search_knowledge_chunks(connection, fts_query, top_k)


def retrieve_context_for_alert(
    connection: sqlite3.Connection,
    alert: Mapping[str, object],
    top_k: int = 6,
) -> list[KnowledgeChunk]:
    """Retrieve the most relevant local sources for one structured alert."""
    return search_knowledge(connection, build_alert_query(alert), top_k)
