"""fastapi backend for vanthex"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, UploadFile
from fastapi.responses import JSONResponse

from .detection import run_detection
from .graph_engine import build_graph, graph_to_json, summarize_graph
from .parsers.linux_auth import parse_file as parse_auth_file
from .parsers.linux_auth import parse_line as parse_auth_line
from .parsers.sysmon import parse_xml
from .timeline import build_timeline

app = FastAPI(
    title="vanthex",
    description="digital forensics and incident reconstruction api",
    version="0.1.0",
)

SAMPLE_DIR = Path(__file__).resolve().parents[2] / "datasets" / "sample_logs"


def _analyze(events):
    timeline = build_timeline(events)
    graph = build_graph(events)
    summary = summarize_graph(graph)
    detections = run_detection(events)
    return {
        "event_count": len(events),
        "timeline": timeline.to_dict(),
        "graph": graph_to_json(graph),
        "graph_summary": {
            "node_count": summary.node_count,
            "edge_count": summary.edge_count,
            "hubs": [
                {"node": n, "centrality": round(s, 4)}
                for n, s in summary.hubs
            ],
            "attack_path": summary.attack_path,
            "attack_path_length": summary.attack_path_length,
        },
        "detections": [d.to_dict() for d in detections],
    }


@app.get("/health")
def health():
    return {"status": "ok", "service": "vanthex", "version": "0.1.0"}


@app.get("/case/sample")
def case_sample():
    """run the built-in sample case."""
    auth_path = SAMPLE_DIR / "auth.log"
    sysmon_path = SAMPLE_DIR / "sysmon.xml"
    if not auth_path.exists() or not sysmon_path.exists():
        return JSONResponse(
            status_code=404,
            content={"error": "sample logs not found"},
        )

    events = []
    events += parse_auth_file(str(auth_path), host="web01")
    events += parse_sysmon_file(str(sysmon_path), host="win01")
    return _analyze(events)


def parse_sysmon_file(path: str, host: str = "unknown"):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return parse_xml(text, host=host)


@app.post("/analyze")
async def analyze(
    auth_log: UploadFile | None = File(default=None),
    sysmon_xml: UploadFile | None = File(default=None),
    host: str = "mixed",
):
    """analyze uploaded log files and return timeline, graph and detections."""
    if auth_log is None and sysmon_xml is None:
        return JSONResponse(
            status_code=400,
            content={"error": "upload at least one file: auth_log or sysmon_xml"},
        )

    events = []

    if auth_log is not None:
        raw = (await auth_log.read()).decode("utf-8", errors="replace")
        for line in raw.splitlines():
            ev = parse_auth_line(line, host=host)
            if ev is not None:
                events.append(ev)

    if sysmon_xml is not None:
        raw = (await sysmon_xml.read()).decode("utf-8", errors="replace")
        events += parse_xml(raw, host=host)

    return _analyze(events)
