"""evidence integrity helpers"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .schema import ForensicEvent, hash_evidence


def build_manifest(events, case_id: str) -> dict:
    events = list(events)
    return {
        "case_id": case_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "event_count": len(events),
        "events": [
            {"event_id": e.event_id, "source_hash": e.source_hash}
            for e in events
        ],
        "manifest_hash": hash_evidence(
            json.dumps([e.source_hash for e in events], sort_keys=True)
        ),
    }


def verify_manifest(manifest: dict, events) -> bool:
    events = list(events)
    if len(events) != manifest["event_count"]:
        return False
    recomputed = hash_evidence(
        json.dumps([e.source_hash for e in events], sort_keys=True)
    )
    return recomputed == manifest["manifest_hash"]


def save_manifest(manifest: dict, path) -> None:
    Path(path).write_text(json.dumps(manifest, indent=2), encoding="utf-8")

