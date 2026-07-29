"""Load curated local knowledge files into deduplicated SQLite chunks."""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import TypedDict

from database import create_knowledge_tables, replace_knowledge_document


DEFAULT_KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent / "knowledge"
SUPPORTED_SUFFIXES = {".json", ".md", ".txt"}
MAX_CHUNK_CHARACTERS = 900


class KnowledgeIngestError(ValueError):
    """Raised when a local source cannot be safely ingested."""


class IngestStats(TypedDict):
    """Counts returned after a directory ingestion."""

    discovered: int
    inserted: int
    updated: int
    skipped: int
    chunks: int


def _hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _required_text(data: dict[str, object], name: str, path: Path) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value.strip():
        raise KnowledgeIngestError(f"{path.name}: {name} must be non-empty text")
    return value.strip()


def _read_json_document(path: Path) -> tuple[dict[str, str], str]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise KnowledgeIngestError(f"Could not read {path.name}: {error}") from error
    if not isinstance(payload, dict):
        raise KnowledgeIngestError(f"{path.name}: root value must be an object")
    content_value = payload.get("content")
    if isinstance(content_value, list) and all(
        isinstance(item, str) for item in content_value
    ):
        content = "\n\n".join(item.strip() for item in content_value if item.strip())
    elif isinstance(content_value, str):
        content = content_value.strip()
    else:
        raise KnowledgeIngestError(
            f"{path.name}: content must be text or a list of text paragraphs"
        )
    if not content:
        raise KnowledgeIngestError(f"{path.name}: content must not be empty")
    metadata = {
        name: _required_text(payload, name, path)
        for name in (
            "title",
            "organization",
            "source_url",
            "external_id",
            "license_info",
            "imported_at",
        )
    }
    return metadata, content


def _read_text_document(path: Path) -> tuple[dict[str, str], str]:
    try:
        content = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as error:
        raise KnowledgeIngestError(f"Could not read {path.name}: {error}") from error
    if not content:
        raise KnowledgeIngestError(f"{path.name}: content must not be empty")
    return (
        {
            "title": path.stem.replace("-", " ").replace("_", " ").title(),
            "organization": "Local knowledge",
            "source_url": "",
            "external_id": path.name,
            "license_info": "Locally supplied content; verify its usage rights.",
            "imported_at": datetime.now(timezone.utc).date().isoformat(),
        },
        content,
    )


def _split_long_paragraph(paragraph: str, maximum: int) -> list[str]:
    words = paragraph.split()
    chunks: list[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if current and len(candidate) > maximum:
            chunks.append(current)
            current = word
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def chunk_text(content: str, maximum: int = MAX_CHUNK_CHARACTERS) -> list[str]:
    """Create paragraph-aware chunks with a predictable maximum size."""
    if maximum < 100:
        raise ValueError("maximum must be at least 100 characters")
    paragraphs = [
        " ".join(paragraph.split())
        for paragraph in content.replace("\r\n", "\n").split("\n\n")
        if paragraph.strip()
    ]
    units = [
        unit
        for paragraph in paragraphs
        for unit in (
            [paragraph]
            if len(paragraph) <= maximum
            else _split_long_paragraph(paragraph, maximum)
        )
    ]
    chunks: list[str] = []
    current = ""
    for unit in units:
        candidate = f"{current}\n\n{unit}".strip()
        if current and len(candidate) > maximum:
            chunks.append(current)
            current = unit
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def ingest_knowledge_directory(
    connection: sqlite3.Connection,
    directory: str | Path = DEFAULT_KNOWLEDGE_DIR,
) -> IngestStats:
    """Ingest supported files and return deterministic deduplication counts."""
    knowledge_path = Path(directory)
    if not knowledge_path.is_dir():
        raise KnowledgeIngestError(
            f"Knowledge directory does not exist: {knowledge_path}"
        )
    files = sorted(
        path
        for path in knowledge_path.rglob("*")
        if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES
    )
    if not files:
        raise KnowledgeIngestError("No supported knowledge files were found")

    create_knowledge_tables(connection)
    stats: IngestStats = {
        "discovered": len(files),
        "inserted": 0,
        "updated": 0,
        "skipped": 0,
        "chunks": 0,
    }
    for path in files:
        if path.suffix.lower() == ".json":
            metadata, content = _read_json_document(path)
        else:
            metadata, content = _read_text_document(path)
        document_hash = _hash_text(
            json.dumps(
                {"metadata": metadata, "content": content},
                sort_keys=True,
                ensure_ascii=False,
            )
        )
        document = {**metadata, "content_hash": document_hash}
        prepared_chunks = []
        for chunk in chunk_text(content):
            searchable = " ".join(
                (
                    metadata["title"],
                    metadata["organization"],
                    metadata["external_id"],
                    chunk,
                )
            )
            prepared_chunks.append((chunk, searchable, _hash_text(chunk)))
        status, _ = replace_knowledge_document(connection, document, prepared_chunks)
        if status == "inserted":
            stats["inserted"] += 1
        elif status == "updated":
            stats["updated"] += 1
        else:
            stats["skipped"] += 1
        if status != "skipped":
            stats["chunks"] += len(prepared_chunks)
    return stats
