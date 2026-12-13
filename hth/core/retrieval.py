"""Local related-finding retrieval for evidence questions.

No model and no network: a small TF-IDF overlap over the findings already in
SQLite. The result is context for the local explainer, never a verdict or a
change to a finding.
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter
from typing import Any

STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "into", "your", "you",
    "are", "was", "were", "has", "have", "had", "not", "but", "can", "could",
    "would", "should", "does", "did", "its", "it's", "they", "them", "their",
    "than", "then", "when", "where", "which", "what", "who", "how", "why",
    "all", "any", "out", "off", "on", "in", "of", "to", "is", "be", "as", "at",
    "or", "an", "a", "by", "if", "so", "we", "our", "may", "also", "using",
}
TOKEN_RE = re.compile(r"[a-z0-9]{3,}")
MAX_CANDIDATES = 500
MAX_DESCRIPTION = 200


def tokens(text: Any) -> set[str]:
    return {
        token
        for token in TOKEN_RE.findall(str(text or "").lower())
        if token not in STOPWORDS
    }


def _evidence_text(raw: Any) -> str:
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return str(raw or "")[:1000]
    if not isinstance(parsed, dict):
        return str(parsed)[:1000]
    return json.dumps(parsed, sort_keys=True, default=str)[:1500]


def _row_tokens(row: Any) -> set[str]:
    return tokens(
        " ".join(
            str(row[key] or "")
            for key in ("title", "description", "entity_ref", "guidance_key")
        )
        + " "
        + _evidence_text(row["evidence"])
    )


def related_findings(
    conn: sqlite3.Connection, row: Any, *, limit: int = 5
) -> list[dict[str, Any]]:
    """Return the open findings most related to ``row``, best first."""
    query = _row_tokens(row)
    if not query:
        return []
    candidates = list(
        conn.execute(
            "SELECT * FROM findings WHERE id <> ?"
            " AND status NOT IN ('resolved', 'false_positive')"
            " ORDER BY last_seen DESC, id DESC LIMIT ?",
            (row["id"], MAX_CANDIDATES),
        )
    )
    if not candidates:
        return []

    documents = [(item, _row_tokens(item)) for item in candidates]
    document_frequency: Counter[str] = Counter()
    for _, doc_tokens in documents:
        document_frequency.update(doc_tokens)
    total = len(documents) + 1
    idf = {
        token: math.log((total + 1) / (count + 1)) + 1.0
        for token, count in document_frequency.items()
    }

    scored: list[tuple[float, Any]] = []
    query_norm = math.sqrt(len(query))
    for item, doc_tokens in documents:
        shared = query & doc_tokens
        if not shared:
            continue
        title_tokens = tokens(item["title"])
        raw = sum(idf.get(token, 1.0) * (3.0 if token in title_tokens else 1.0) for token in shared)
        score = raw / (query_norm * math.sqrt(max(1, len(doc_tokens))))
        if str(item["guidance_key"] or "") and item["guidance_key"] == row["guidance_key"]:
            score += 0.35
        if item["module"] == row["module"]:
            score += 0.15
        scored.append((score, item))

    scored.sort(key=lambda pair: pair[0], reverse=True)
    related: list[dict[str, Any]] = []
    for score, item in scored[: max(1, limit)]:
        description = " ".join(str(item["description"] or "").split())
        related.append(
            {
                "id": int(item["id"]),
                "title": str(item["title"]),
                "severity": str(item["severity"]),
                "module": str(item["module"]),
                "status": str(item["status"]),
                "description": description[:MAX_DESCRIPTION],
                "score": round(score, 3),
            }
        )
    return related
