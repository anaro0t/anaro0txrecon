"""Command line interface for anaro0txrecon."""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .modules import certs as certs_mod
from .modules import dns as dns_mod
from .modules import http as http_mod
from .modules import ports as ports_mod
from .modules import subdomains as subdomains_mod
from .modules import wayback as wayback_mod
from .modules import whois as whois_mod
from .net import DNSQueryError, Resolver
from .ui import Console, enable_windows_vt

COMMANDS = ("scan", "dns", "subdomains", "ports", "http", "whois", "wayback", "certs")
HOST_RE = re.compile(r"^[a-z0-9_.:\-\[\]]+$")

EPILOG = """\
examples:
  anaro0txrecon example.com                  full scan (dns, whois, subs, ports, http)
  anaro0txrecon dns example.com              DNS records only
  anaro0txrecon subdomains example.com --passive
  anaro0txrecon ports example.com --ports 1-1024
  anaro0txrecon http example.com --max-hosts 50
  anaro0txrecon whois example.com --raw
  anaro0txrecon wayback example.com --limit 500
  anaro0txrecon certs example.com --verify
  anaro0txrecon scan example.com --json -o report.json

Only scan systems you own or have written permission to test.
"""


def _configure_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    enable_windows_vt()


def normalize_target(raw: str) -> str:
    target = raw.strip()
    if not target:
        raise SystemExit("empty target")
    if "://" in target:
        target = urlsplit(target).hostname or target
    else:
        target = target.split("/", 1)[0]
    target = target.split("@")[-1]
    if target.startswith("["):
        closing = target.find("]")
        if closing > 0:
            target = target[1:closing]
    elif target.count(":") == 1:
        target = target.rsplit(":", 1)[0]
    target = target.strip(".").lower()
    if target and not target.isascii():
        try:
            target = target.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise SystemExit(f"invalid target: {raw!r}") from exc
    if not target or not HOST_RE.match(target):
        raise SystemExit(f"invalid target: {raw!r}")
    return target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="anaro0txrecon",
        description="Async recon toolkit: DNS, subdomains, ports, HTTP, WHOIS/ASN, Wayback, crt.sh.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", "-V", action="version", version=f"anaro0txrecon {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--timeout", type=float, default=3.0, metavar="SEC", help="per-operation timeout (default: 3.0)")
    common.add_argument("--concurrency", type=int, default=50, metavar="N", help="parallel tasks (default: 50)")
    common.add_argument(
        "--resolver",
        default="1.1.1.1,8.8.8.8",
        metavar="LIST",
        help="comma separated DNS servers, or 'system' (OS resolver for A/AAAA only)",
    )
    common.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    common.add_argument("-v", "--verbose", action="store_true", help="show extra detail")
    common.add_argument("--json", action="store_true", help="print machine readable JSON only")
    common.add_argument("-o", "--output", metavar="FILE", help="write the JSON result to FILE")

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def command(name: str, help_text: str, handler) -> argparse.ArgumentParser:
        sp = sub.add_parser(
            name,
            help=help_text,
            description=help_text,
            parents=[common],
            formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        )
        sp.add_argument("target", help="domain or IP address")
        sp.set_defaults(handler=handler)
        return sp

    scan = command("scan", "full recon run (dns + whois + subdomains + ports + http)", _cmd_scan)
    scan.add_argument(
        "--ports",
        default="top20",
        help="'top20', 'top100', '1-1024', 'full' (1-65535) or a comma list",
    )
    scan.add_argument("--max-hosts", type=int, default=25, help="max hosts to probe over HTTP")
    scan.add_argument("--passive", action="store_true", help="also pull subdomains from crt.sh")
    scan.add_argument("--show-wildcard", action="store_true", help="keep wildcard DNS matches")
    scan.add_argument("--wayback", action="store_true", help="include archived URLs")
    scan.add_argument("--certs", action="store_true", help="include certificate transparency names")

    command("dns", "enumerate DNS records (A, AAAA, NS, MX, TXT, CNAME, SOA, CAA)", _cmd_dns)

    subs = command("subdomains", "brute-force subdomains with a built-in wordlist", _cmd_subdomains)
    subs.add_argument("--wordlist", metavar="FILE", help="custom wordlist (one name per line)")
    subs.add_argument("--passive", action="store_true", help="also pull names from crt.sh")
    subs.add_argument("--show-wildcard", action="store_true", help="keep wildcard DNS matches")

    port = command("ports", "TCP connect scan with banner grabbing", _cmd_ports)
    port.add_argument(
        "--ports",
        default="top20",
        help="'top20', 'top100', '1-1024', 'full' (1-65535) or a comma list",
    )
    port.add_argument("--banner", action=argparse.BooleanOptionalAction, default=True, help="grab service banners")

    http = command("http", "probe HTTP(S): status, title, tech, TLS", _cmd_http)
    http.add_argument("--max-hosts", type=int, default=100, help="max hosts to probe")
    http.add_argument("--follow", action=argparse.BooleanOptionalAction, default=True, help="follow redirects")

    whois = command("whois", "WHOIS registration data + ASN ownership", _cmd_whois)
    whois.add_argument("--raw", action="store_true", help="print the raw WHOIS response")
    whois.add_argument("--no-asn", action="store_true", help="skip the ASN lookups")

    wayback = command("wayback", "historical URLs from the Wayback Machine", _cmd_wayback)
    wayback.add_argument("--limit", type=int, default=200, help="max CDX rows")

    certs = command("certs", "subdomains from certificate transparency (crt.sh)", _cmd_certs)
    certs.add_argument("--limit", type=int, default=300, help="max names to display")
    certs.add_argument("--verify", action="store_true", help="resolve every name")

    return parser


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
async def _cmd_dns(args, con, resolver) -> dict:
    return await dns_mod.run(normalize_target(args.target), resolver, con)


async def _cmd_subdomains(args, con, resolver) -> dict:
    return await subdomains_mod.run(
        normalize_target(args.target),
        resolver,
        con,
        concurrency=args.concurrency,
        wordlist=args.wordlist,
        passive=args.passive,
        show_wildcard=args.show_wildcard,
        timeout=args.timeout,
    )


async def _cmd_ports(args, con, resolver) -> dict:
    target = normalize_target(args.target)
    try:
        ips = await resolver.all_ips(target)
    except DNSQueryError:
        ips = []
    con.field("target", f"{target} \u2192 {', '.join(ips) if ips else 'unresolved'}")
    return await ports_mod.run(
        ips,
        con,
        ports=args.ports,
        concurrency=max(args.concurrency * 4, 100),
        timeout=min(3.0, max(1.0, args.timeout)),
        banner=args.banner,
    )


async def _cmd_http(args, con, resolver) -> dict:
    target = normalize_target(args.target)
    hosts = [target]
    if not _is_ip(target):
        hosts.append(f"www.{target}")
    con.field("target", target)
    return await http_mod.run(
        hosts,
        con,
        timeout=max(5.0, args.timeout + 3.0),
        concurrency=min(10, max(1, args.concurrency)),
        follow=args.follow,
        max_hosts=args.max_hosts,
    )


async def _cmd_whois(args, con, resolver) -> dict:
    return await whois_mod.run(
        normalize_target(args.target),
        resolver,
        con,
        asn=not args.no_asn,
        raw=args.raw,
        timeout=max(5.0, args.timeout * 2),
    )


async def _cmd_wayback(args, con, resolver) -> dict:
    return await wayback_mod.run(normalize_target(args.target), con, limit=args.limit)


async def _cmd_certs(args, con, resolver) -> dict:
    return await certs_mod.run(
        normalize_target(args.target),
        con,
        limit=args.limit,
        verify=args.verify,
        resolver=resolver,
    )


async def _cmd_scan(args, con, resolver) -> dict:
    domain = normalize_target(args.target)

    # DNS, WHOIS and subdomain enumeration do not depend on each other, so run
    # them together. WHOIS output is buffered and flushed at the end because it
    # is often the slowest step and would otherwise hide the interesting data.
    whois_con = Console(
        color=con.color,
        silent=con.silent,
        verbose=con.verbose,
        buffer=True,
    )
    dns_task = asyncio.create_task(dns_mod.run(domain, resolver, con))
    whois_task = asyncio.create_task(whois_mod.run(domain, resolver, whois_con, asn=True))
    subs_task = asyncio.create_task(
        subdomains_mod.run(
            domain,
            resolver,
            con,
            concurrency=args.concurrency,
            passive=args.passive,
            show_wildcard=args.show_wildcard,
            timeout=args.timeout,
        )
    )

    dns_result = await dns_task
    subs_result = await subs_task

    # Include addresses resolved from discovered in-scope subdomains, not
    # only the apex domain. Keep the hostname-to-address map in the report so
    # shared hosting/CDN addresses remain attributable to their discovered names.
    host_ips: dict[str, list[str]] = {domain: sorted(
        set(dns_result.get("A", [])) | set(dns_result.get("AAAA", []))
    )}
    for item in subs_result.get("found", []):
        host_ips[item["host"]] = sorted(set(item.get("ips", [])))
    ips = sorted({ip for values in host_ips.values() for ip in values})
    ports_con = Console(
        color=con.color,
        silent=con.silent,
        verbose=con.verbose,
        buffer=True,
    )
    ports_task = None
    if ips:
        ports_task = asyncio.create_task(
            ports_mod.run(
                ips,
                ports_con,
                ports=args.ports,
                concurrency=max(args.concurrency * 4, 100),
                timeout=min(3.0, max(1.0, args.timeout)),
            )
        )
    else:
        con.warn("no A/AAAA records - skipping port scan")

    http_con = Console(
        color=con.color,
        silent=con.silent,
        verbose=con.verbose,
        buffer=True,
    )
    hosts = [domain] + [item["host"] for item in subs_result.get("found", [])]
    http_task = asyncio.create_task(
        http_mod.run(
            hosts,
            http_con,
            timeout=max(5.0, args.timeout + 3.0),
            concurrency=min(10, max(1, args.concurrency)),
            max_hosts=max(1, args.max_hosts),
        )
    )

    # flush in a stable order even though ports/http/whois run concurrently
    ports_result = await ports_task if ports_task else {"targets": [], "open": []}
    http_result = await http_task
    whois_result = await whois_task
    ports_con.flush()
    http_con.flush()
    whois_con.flush()

    results: dict = {
        "target": domain,
        "dns": dns_result,
        "whois": whois_result,
        "subdomains": subs_result,
        "ports": ports_result,
        "host_ips": host_ips,
        "http": http_result,
    }
    if args.wayback:
        results["wayback"] = await wayback_mod.run(domain, con)
    if args.certs:
        results["certs"] = await certs_mod.run(domain, con, resolver=resolver)

    return results


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def make_resolver(args) -> Resolver:
    raw = (args.resolver or "").strip()
    if raw.lower() == "system":
        return Resolver(timeout=args.timeout, system=True)
    servers = [part.strip() for part in raw.split(",") if part.strip()]
    invalid = []
    for server in servers:
        try:
            ipaddress.ip_address(server)
        except ValueError:
            invalid.append(server)
    if invalid:
        raise SystemExit(
            f"invalid DNS server(s): {', '.join(invalid)} (use IP addresses or 'system')"
        )
    return Resolver(servers=servers or None, timeout=args.timeout)


def _write_json(path: str, payload: dict) -> None:
    target = Path(path).expanduser()
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, default=str, ensure_ascii=False), encoding="utf-8")


async def _dispatch(args) -> int:
    con = Console(
        color=False if args.no_color else None,
        silent=args.json,
        verbose=args.verbose,
    )
    if not args.json:
        con.banner(__version__)

    resolver = make_resolver(args)
    started = time.perf_counter()
    result = await args.handler(args, con, resolver)
    elapsed = time.perf_counter() - started

    if args.output:
        _write_json(args.output, result)
        if not args.json:
            con.print()
            con.ok(f"JSON written to {args.output}")
    if args.json:
        json.dump(result, sys.stdout, indent=2, default=str, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        con.print()
        con.note(f"done in {elapsed:.1f}s")
    return 0


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    argv = list(sys.argv[1:] if argv is None else argv)

    if not argv or argv[0] in ("-h", "--help"):
        build_parser().print_help()
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"anaro0txrecon {__version__}")
        return 0
    if argv[0] not in COMMANDS:
        argv.insert(0, "scan")

    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "handler", None):
        return 0

    try:
        return asyncio.run(_dispatch(args))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except SystemExit:
        raise
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        if getattr(args, "verbose", False):
            raise
        return 1
