"""parses windows sysmon xml events into ForensicEvent objects"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from ..schema import EventType, ForensicEvent, hash_evidence, make_event_id

SOURCE = "windows.sysmon"


def _local(tag: str) -> str:
    """strip the {namespace} prefix from an ElementTree tag."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find(node, name: str):
    for child in node:
        if _local(child.tag) == name:
            return child
    return None


def _iter(node, name: str):
    for child in node.iter():
        if _local(child.tag) == name:
            yield child


def _parse_ts(value: str) -> datetime | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(value.strip(), fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _get(data: dict, key: str) -> str:
    return (data.get(key) or "").strip()


def _make_event(
    *,
    raw: str,
    timestamp: datetime,
    event_type: EventType,
    host: str,
    user: str | None = None,
    process_name: str | None = None,
    process_id: int | None = None,
    parent_process_id: int | None = None,
    file_path: str | None = None,
    remote_ip: str | None = None,
    remote_port: int | None = None,
    tags: list[str] | None = None,
) -> ForensicEvent:
    return ForensicEvent(
        event_id=make_event_id(SOURCE, raw),
        timestamp=timestamp,
        event_type=event_type,
        host=host,
        user=user,
        process_name=process_name,
        process_id=process_id,
        parent_process_id=parent_process_id,
        file_path=file_path,
        remote_ip=remote_ip,
        remote_port=remote_port,
        raw_source=raw,
        source_hash=hash_evidence(raw),
        confidence=1.0,
        tags=tags or [],
    )


def _split_pid(value: str) -> int | None:
    if not value:
        return None
    m = re.match(r"(\d+)", value)
    return int(m.group(1)) if m else None


def parse_xml(xml_text: str, host: str = "unknown") -> list[ForensicEvent]:
    events: list[ForensicEvent] = []
    root = ET.fromstring(xml_text)

    for event_node in _iter(root, "Event"):
        system = _find(event_node, "System")
        if system is None:
            continue

        event_id_node = _find(system, "EventID")
        if event_id_node is None or event_id_node.text is None:
            continue
        try:
            sysmon_id = int(event_id_node.text.strip())
        except ValueError:
            continue

        time_node = _find(system, "TimeCreated")
        if time_node is None:
            continue
        ts = _parse_ts(time_node.attrib.get("SystemTime", ""))
        if ts is None:
            continue

        data: dict[str, str] = {}
        for item in _iter(event_node, "Data"):
            name = item.attrib.get("Name")
            if name:
                data[name] = (item.text or "").strip()

        raw = ET.tostring(event_node, encoding="unicode")

        if sysmon_id == 1:
            events.append(_make_event(
                raw=raw, timestamp=ts, event_type=EventType.PROCESS_START,
                host=host,
                user=_get(data, "User") or None,
                process_name=_get(data, "Image") or None,
                process_id=_split_pid(_get(data, "ProcessId")),
                parent_process_id=_split_pid(_get(data, "ParentProcessId")),
                tags=["sysmon:1"],
            ))
        elif sysmon_id == 3:
            events.append(_make_event(
                raw=raw, timestamp=ts, event_type=EventType.NETWORK_CONNECT,
                host=host,
                user=_get(data, "User") or None,
                process_name=_get(data, "Image") or None,
                process_id=_split_pid(_get(data, "ProcessId")),
                remote_ip=_get(data, "DestinationIp") or None,
                remote_port=_split_pid(_get(data, "DestinationPort")),
                tags=["sysmon:3"],
            ))
        elif sysmon_id == 11:
            events.append(_make_event(
                raw=raw, timestamp=ts, event_type=EventType.FILE_MODIFY,
                host=host,
                user=_get(data, "User") or None,
                process_name=_get(data, "Image") or None,
                file_path=_get(data, "TargetFilename") or None,
                tags=["sysmon:11"],
            ))

    return events


def parse_file(path: str, host: str = "unknown") -> list[ForensicEvent]:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return parse_xml(f.read(), host=host)
