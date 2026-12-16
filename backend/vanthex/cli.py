"""tiny cli for vanthex"""
import argparse
from .parsers.linux_auth import parse_file as parse_auth
from .parsers.sysmon import parse_file as parse_sysmon
from .timeline import build_timeline
from .graph_engine import build_graph, summarize_graph, export_json
from .detection import run_detection


def _load_events(args):
    events = []
    if getattr(args, "auth", None):
        events += parse_auth(args.auth, host=args.host)
    if getattr(args, "sysmon", None):
        events += parse_sysmon(args.sysmon, host=args.host)
    return events


def cmd_parse(args):
    if args.source == "auth":
        events = parse_auth(args.input, host=args.host)
    elif args.source == "sysmon":
        events = parse_sysmon(args.input, host=args.host)
    else:
        raise SystemExit(f"unknown source: {args.source}")

    print(f"parsed {len(events)} events from {args.input}")
    for e in events[:args.limit]:
        user = e.user or "-"
        ip = e.remote_ip or "-"
        print(
            f"  {e.timestamp:%Y-%m-%d %H:%M:%S}  "
            f"{e.event_type.value:<16}  {user:<10}  {ip}"
        )
    if len(events) > args.limit:
        print(f"  ... and {len(events) - args.limit} more")


def cmd_timeline(args):
    events = _load_events(args)
    if not events:
        raise SystemExit("no events. pass --auth and/or --sysmon")

    tl = build_timeline(events, gap_threshold_seconds=args.gap)
    print(f"timeline: {tl.total} events, {len(tl.gaps)} gaps")
    for entry in tl.entries:
        e = entry.event
        user = e.user or "-"
        ip = e.remote_ip or "-"
        flag = " <-- gap" if entry.gap_seconds >= args.gap else ""
        print(
            f"  {e.timestamp:%Y-%m-%d %H:%M:%S}  "
            f"{entry.severity:<6}  {e.event_type.value:<16}  "
            f"{user:<10}  {ip}{flag}"
        )


def cmd_graph(args):
    events = _load_events(args)
    if not events:
        raise SystemExit("no events. pass --auth and/or --sysmon")

    g = build_graph(events)
    summary = summarize_graph(g)

    print(f"graph: {summary.node_count} nodes, {summary.edge_count} edges")
    print("top hubs:")
    for node, score in summary.hubs:
        print(f"  {node}  centrality={score:.3f}")

    if summary.attack_path:
        print(f"likely attack path ({summary.attack_path_length} hops):")
        for i, node in enumerate(summary.attack_path):
            arrow = "  -> " if i > 0 else "  "
            print(f"{arrow}{node}")
    else:
        print("likely attack path: not found")

    if args.export:
        export_json(g, args.export)
        print(f"exported graph json to {args.export}")


def cmd_detect(args):
    events = _load_events(args)
    if not events:
        raise SystemExit("no events. pass --auth and/or --sysmon")

    results = run_detection(events)
    if not results:
        print("no detections")
        return

    print(f"detections: {len(results)}")
    for d in results:
        print(f"  [{d.rule_id}] {d.name}")
        print(f"    mitre: {d.mitre}")
        print(f"    confidence: {d.confidence:.2f}")
        print(f"    reason: {d.explanation}")
        print(f"    matched events: {len(d.matched_events)}")
        for e in d.matched_events[:3]:
            print(
                f"      - {e.timestamp:%Y-%m-%d %H:%M:%S} "
                f"{e.event_type.value} {e.user or '-'} {e.remote_ip or '-'}"
            )


def cmd_serve(args):
    import uvicorn
    uvicorn.run(
        "vanthex.api:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )


def main():
    p = argparse.ArgumentParser(prog="vanthex")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("parse", help="parse a log file")
    sp.add_argument("--source", choices=["auth", "sysmon"], required=True)
    sp.add_argument("--input", required=True)
    sp.add_argument("--host", default="unknown")
    sp.add_argument("--limit", type=int, default=20)
    sp.set_defaults(func=cmd_parse)

    tp = sub.add_parser("timeline", help="merge logs into a timeline")
    tp.add_argument("--auth")
    tp.add_argument("--sysmon")
    tp.add_argument("--host", default="unknown")
    tp.add_argument("--gap", type=float, default=3600.0)
    tp.set_defaults(func=cmd_timeline)

    gp = sub.add_parser("graph", help="build a relationship graph")
    gp.add_argument("--auth")
    gp.add_argument("--sysmon")
    gp.add_argument("--host", default="unknown")
    gp.add_argument("--export", help="write graph json to path")
    gp.set_defaults(func=cmd_graph)

    dp = sub.add_parser("detect", help="run explainable detections")
    dp.add_argument("--auth")
    dp.add_argument("--sysmon")
    dp.add_argument("--host", default="unknown")
    dp.set_defaults(func=cmd_detect)

    sv = sub.add_parser("serve", help="run the fastapi server")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--reload", action="store_true")
    sv.set_defaults(func=cmd_serve)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
