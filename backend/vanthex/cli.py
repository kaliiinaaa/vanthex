"""tiny cli for vanthex"""
import argparse
from .parsers.linux_auth import parse_file


def cmd_parse(args):
    events = parse_file(args.input, host=args.host)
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


def main():
    p = argparse.ArgumentParser(prog="vanthex")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("parse", help="parse a log file")
    sp.add_argument("--source", default="auth", choices=["auth"])
    sp.add_argument("--input", required=True)
    sp.add_argument("--host", default="unknown")
    sp.add_argument("--limit", type=int, default=20)
    sp.set_defaults(func=cmd_parse)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

