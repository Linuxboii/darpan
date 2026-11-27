"""Command line interface for darpan."""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys

from . import __version__, ct, dns

EXIT_OK = 0
EXIT_NONE_FOUND = 1
EXIT_ERROR = 2


class Palette:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _c(self, code, text):
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def green(self, t):
        return self._c("32", t)

    def yellow(self, t):
        return self._c("33", t)

    def red(self, t):
        return self._c("31", t)

    def dim(self, t):
        return self._c("2", t)

    def bold(self, t):
        return self._c("1", t)


def _color_supported(stream, disabled: bool) -> bool:
    if disabled or os.environ.get("NO_COLOR"):
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables VT processing on Windows 10+ consoles
    return True


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="darpan",
        description="Passive subdomain discovery from Certificate Transparency logs (crt.sh).",
        epilog="Use only against domains you own or are authorized to assess.",
    )
    p.add_argument("domain", help="target domain, e.g. example.com")
    p.add_argument("-r", "--resolve", action="store_true", help="resolve every name found (threaded getaddrinfo)")
    p.add_argument("-t", "--threads", type=int, default=20, help="resolver threads (default: 20)")
    p.add_argument("--only-resolved", action="store_true", help="with --resolve, keep only names that resolve to real (non-wildcard) addresses")
    p.add_argument("--no-wildcards", action="store_true", help="drop names that only appear as *.name wildcard certificates")
    p.add_argument("--current", action="store_true", help="ignore expired certificates")
    p.add_argument("-f", "--format", choices=("txt", "json", "csv"), default="txt", help="output format (default: txt)")
    p.add_argument("--json", action="store_true", help="shortcut for --format json")
    p.add_argument("-o", "--output", metavar="FILE", help="write results to FILE instead of stdout")
    p.add_argument("-i", "--input", metavar="FILE", help="parse a saved crt.sh JSON response instead of querying the network")
    p.add_argument("--timeout", type=float, default=60.0, help="crt.sh HTTP timeout in seconds (default: 60)")
    p.add_argument("--retries", type=int, default=3, help="crt.sh attempts before giving up (default: 3)")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress or summary on stderr")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def collect(records, resolved=None, statuses=None):
    rows = []
    for name in ct.sort_names(records):
        row = records[name].to_dict()
        if resolved is not None:
            row["ips"] = resolved.get(name, [])
            row["status"] = statuses.get(name, dns.STATUS_UNRESOLVED)
        rows.append(row)
    return rows


def render_txt(rows, resolving: bool, pal: Palette) -> str:
    if not resolving:
        return "".join(r["name"] + "\n" for r in rows)
    width = max((len(r["name"]) for r in rows), default=4)
    swidth = len(dns.STATUS_UNRESOLVED)
    out = []
    for r in rows:
        status = r["status"]
        colored = {
            dns.STATUS_RESOLVED: pal.green,
            dns.STATUS_WILDCARD: pal.yellow,
            dns.STATUS_UNRESOLVED: pal.dim,
        }[status](status.ljust(swidth))
        ips = ", ".join(r["ips"]) if r["ips"] else "-"
        out.append(f"{r['name'].ljust(width)}  {colored}  {ips}\n")
    return "".join(out)


def render_csv(rows, resolving: bool) -> str:
    buf = io.StringIO()
    cols = ["name", "wildcard_cert", "wildcard_only", "cert_count", "first_seen", "last_seen", "issuers"]
    if resolving:
        cols += ["status", "ips"]
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for r in rows:
        vals = []
        for c in cols:
            v = r.get(c)
            if isinstance(v, list):
                v = ";".join(v)
            elif isinstance(v, bool):
                v = "yes" if v else "no"
            vals.append("" if v is None else v)
        w.writerow(vals)
    return buf.getvalue()


def render_json(domain, rows, wildcard_map, resolving: bool) -> str:
    doc = {
        "domain": domain,
        "source": "crt.sh",
        "count": len(rows),
        "results": rows,
    }
    if resolving:
        doc["wildcard_dns"] = {z: sorted(ips) for z, ips in sorted(wildcard_map.items())}
    return json.dumps(doc, indent=2) + "\n"


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.json:
        args.format = "json"
    err_pal = Palette(_color_supported(sys.stderr, args.no_color))
    out_pal = Palette(args.output is None and args.format == "txt" and _color_supported(sys.stdout, args.no_color))

    def note(msg):
        if not args.quiet:
            print(msg, file=sys.stderr)

    try:
        domain = ct.normalize_domain(args.domain)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        if args.input:
            entries = ct.load_json_file(args.input)
            note(err_pal.dim(f"[*] loaded {len(entries) if isinstance(entries, list) else 0} CT entries from {args.input}"))
        else:
            note(err_pal.dim(f"[*] querying crt.sh for %.{domain} ..."))
            entries = ct.fetch_crtsh(domain, timeout=args.timeout, retries=max(1, args.retries), current_only=args.current)
            note(err_pal.dim(f"[*] {len(entries)} certificate log entries received"))
        records = ct.parse_entries(entries, domain, current_only=args.current)
    except ct.CTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.no_wildcards:
        records = {n: r for n, r in records.items() if not r.wildcard_only}

    resolved = statuses = None
    wildcard_map: dict = {}
    if args.resolve and records:
        zones = {domain} | {n for n, r in records.items() if r.seen_wildcard}
        note(err_pal.dim(f"[*] probing {len(zones)} zone(s) for wildcard DNS"))
        wildcard_map = dns.probe_wildcards(zones, threads=args.threads)
        for zone, ips in sorted(wildcard_map.items()):
            note(err_pal.yellow(f"[!] wildcard DNS at *.{zone} -> {', '.join(sorted(ips))}"))
        note(err_pal.dim(f"[*] resolving {len(records)} name(s) with {args.threads} threads"))
        resolved = dns.resolve_many(records, threads=args.threads)
        statuses = {n: dns.classify(n, ips, wildcard_map) for n, ips in resolved.items()}
        if args.only_resolved:
            records = {n: r for n, r in records.items() if statuses[n] == dns.STATUS_RESOLVED}

    rows = collect(records, resolved, statuses)
    resolving = resolved is not None
    if args.format == "json":
        text = render_json(domain, rows, wildcard_map, resolving)
    elif args.format == "csv":
        text = render_csv(rows, resolving)
    else:
        text = render_txt(rows, resolving, out_pal)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
            return EXIT_ERROR
    else:
        sys.stdout.write(text)

    summary = f"[+] {len(rows)} unique name(s) for {domain}"
    if resolving:
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in (dns.STATUS_RESOLVED, dns.STATUS_WILDCARD, dns.STATUS_UNRESOLVED)}
        summary += f" ({counts['resolved']} resolved, {counts['wildcard']} wildcard, {counts['unresolved']} unresolved)"
    if args.output:
        summary += f" -> {args.output}"
    note(err_pal.bold(summary))
    return EXIT_OK if rows else EXIT_NONE_FOUND
