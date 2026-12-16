"""tiny cli for vanthex"""
import argparse
from .parsers.linux_auth import parse_file as parse_auth
from .parsers.sysmon import parse_file as parse_sysmon
from .timeline import build_timeline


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
    events = []
    if args.auth:
        events += parse_auth(args.auth, host=args.host)
    if args.sysmon:
        events += parse_sysmon(args.sysmon, host=args.host)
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

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
