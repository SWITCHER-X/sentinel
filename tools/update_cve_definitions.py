#!/usr/bin/env python3
"""Update / inspect SENTINEL's local CVE intelligence definitions (CISA KEV).

Examples:
  tools/update_cve_definitions.py --if-due        # timer/manual refresh
  tools/update_cve_definitions.py --force         # always fetch
  tools/update_cve_definitions.py --status
  tools/update_cve_definitions.py --query "citrix"
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "collector"))
import sentinel_cve as cve  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SENTINEL CVE definitions updater (CISA KEV)")
    parser.add_argument("--status", action="store_true", help="print current definitions metadata")
    parser.add_argument("--query", metavar="TEXT", help="search the local definitions")
    parser.add_argument("--limit", type=int, default=20, help="search result limit (max 200)")
    parser.add_argument("--if-due", action="store_true",
                        help="only fetch when older than SENTINEL_CVE_UPDATE_HOURS")
    parser.add_argument("--force", action="store_true", help="fetch even if the window is fresh")
    parser.add_argument("--url", help="override the feed URL")
    parser.add_argument("--path", help="override the definitions file path")
    parser.add_argument("--timeout", type=float, help="HTTP timeout in seconds")
    args = parser.parse_args(argv)

    try:
        if args.status:
            print(json.dumps(cve.summary(args.path), indent=2))
            return 0
        if args.query is not None:
            print(json.dumps(cve.search(args.query, limit=args.limit, path=args.path),
                             indent=2, ensure_ascii=False))
            return 0
        if args.if_due and not args.force:
            result = cve.update_if_due(url=args.url, timeout=args.timeout, path=args.path)
        else:
            result = cve.update_definitions(force=True, url=args.url,
                                            timeout=args.timeout, path=args.path)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except cve.CveUpdateError as exc:
        print(f"CVE update failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
