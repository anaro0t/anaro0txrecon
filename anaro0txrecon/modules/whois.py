"""WHOIS (via raw TCP/43) and ASN/ownership lookup (via Team Cymru DNS)."""
from __future__ import annotations

import asyncio
import ipaddress
import re

from ..net import DNSQueryError, Resolver
from ..ui import Console

IANA_WHOIS = "whois.iana.org"

TLD_WHOIS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io": "whois.nic.io",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
    "me": "whois.nic.me",
    "co": "whois.nic.co",
    "ai": "whois.nic.ai",
    "xyz": "whois.nic.xyz",
    "info": "whois.afilias.net",
    "biz": "whois.biz",
    "us": "whois.nic.us",
    "uk": "whois.nic.uk",
    "de": "whois.denic.de",
    "fr": "whois.nic.fr",
    "nl": "whois.domain-registry.nl",
    "ru": "whois.tcinet.ru",
    "in": "whois.registry.in",
    "jp": "whois.jprs.jp",
    "au": "whois.auda.org.au",
    "ca": "whois.cira.ca",
    "se": "whois.iis.se",
    "no": "whois.norid.no",
    "ch": "whois.nic.ch",
    "it": "whois.nic.it",
    "es": "whois.nic.es",
    "br": "whois.registro.br",
    "pl": "whois.dns.pl",
    "edu": "whois.educause.edu",
    "gov": "whois.dotgov.gov",
    "sh": "whois.nic.sh",
    "cc": "ccwhois.verisign-grs.com",
    "tv": "tvwhois.verisign-grs.com",
}

FIELD_PATTERNS = {
    "registrar": [
        r"^\s*Registrar:\s*(.+)$",
        r"^\s*Registrar Name:\s*(.+)$",
        r"^\s*sponsoring registrar:\s*(.+)$",
        r"^\s*registrar:\s*(.+)$",
    ],
    "created": [
        r"^\s*Creation Date:\s*(.+)$",
        r"^\s*Created On:\s*(.+)$",
        r"^\s*created:\s*(.+)$",
        r"^\s*Registration Time:\s*(.+)$",
        r"^\s*Domain Registration Date:\s*(.+)$",
        r"^\s*Registered on:\s*(.+)$",
    ],
    "expires": [
        r"^\s*Registry Expiry Date:\s*(.+)$",
        r"^\s*Registrar Registration Expiration Date:\s*(.+)$",
        r"^\s*Expiration Date:\s*(.+)$",
        r"^\s*Expiry Date:\s*(.+)$",
        r"^\s*paid-till:\s*(.+)$",
        r"^\s*Expiration time:\s*(.+)$",
    ],
    "updated": [
        r"^\s*Updated Date:\s*(.+)$",
        r"^\s*Last Updated On:\s*(.+)$",
        r"^\s*last-modified:\s*(.+)$",
    ],
}

NS_PATTERN = re.compile(r"^\s*(?:Name Server|nserver|Name servers?):\s*(\S+)", re.IGNORECASE | re.MULTILINE)
STATUS_PATTERN = re.compile(r"^\s*(?:Domain Status|status):\s*(\S+)", re.IGNORECASE | re.MULTILINE)


async def whois_query(server: str, query: str, timeout: float = 10.0) -> str:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), timeout)
    try:
        writer.write(query.encode("utf-8", "replace") + b"\r\n")
        await asyncio.wait_for(writer.drain(), timeout)
        chunks: list[bytes] = []
        while True:
            chunk = await asyncio.wait_for(reader.read(4096), timeout)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _printable(text: str) -> str:
    """Strip control characters from a single-line WHOIS field."""
    return "".join(ch if (ch.isprintable() or ch == "\t") else " " for ch in text)


def _printable_block(text: str) -> str:
    """Strip control characters but keep line breaks for the raw response."""
    return "".join(ch if (ch in "\n\r\t" or ch.isprintable()) else " " for ch in text)


def _first(pattern_list: list[str], text: str) -> str:
    for pattern in pattern_list:
        match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
        if match:
            return _printable(match.group(1).strip())
    return ""


def _whois_server(domain: str, raw_iana: str) -> str:
    match = re.search(r"(?im)^refer:\s*(\S+)", raw_iana)
    if match:
        return match.group(1).strip()
    tld = domain.rsplit(".", 1)[-1].lower()
    return TLD_WHOIS.get(tld, "")


async def whois_domain(domain: str, *, timeout: float = 10.0) -> dict:
    info: dict = {"domain": domain, "server": "", "raw": ""}
    try:
        iana = await whois_query(IANA_WHOIS, domain, timeout)
    except Exception as exc:
        info["error"] = f"IANA lookup failed: {exc}"
        return info

    server = _whois_server(domain, iana)
    if not server:
        info["error"] = "could not determine a WHOIS server"
        return info
    info["server"] = server

    try:
        raw = await whois_query(server, domain, timeout)
    except Exception as exc:
        info["error"] = f"{server}: {exc}"
        return info

    info["raw"] = _printable_block(raw)
    for key, patterns in FIELD_PATTERNS.items():
        info[key] = _first(patterns, raw)
    info["nameservers"] = sorted({_printable(ns.lower().rstrip(".")) for ns in NS_PATTERN.findall(raw)})
    info["status"] = sorted({_printable(status.split()[0]) for status in STATUS_PATTERN.findall(raw)})
    return info


async def asn_lookup(ip: str, resolver: Resolver) -> dict:
    entry: dict = {"ip": ip, "asn": "", "prefix": "", "country": "", "registry": "", "org": ""}
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return entry
    pointer = address.reverse_pointer
    if address.version == 4:
        stem = pointer.replace(".in-addr.arpa", "")
        zone = "origin.asn.cymru.com"
    else:
        stem = pointer.replace(".ip6.arpa", "")
        zone = "origin6.asn.cymru.com"

    try:
        records = await resolver.values(f"{stem}.{zone}", "TXT")
    except DNSQueryError:
        records = []
    if records:
        parts = [part.strip() for part in records[0].split("|")]
        entry["asn"] = parts[0] if parts else ""
        entry["prefix"] = parts[1] if len(parts) > 1 else ""
        entry["country"] = parts[2] if len(parts) > 2 else ""
        entry["registry"] = parts[3] if len(parts) > 3 else ""

    if entry["asn"]:
        first_asn = entry["asn"].split()[0]
        try:
            org_records = await resolver.values(f"AS{first_asn}.asn.cymru.com", "TXT")
        except DNSQueryError:
            org_records = []
        if org_records:
            parts = [part.strip() for part in org_records[0].split("|")]
            if len(parts) >= 5:
                entry["org"] = parts[4]

    return entry


async def run(
    domain: str,
    resolver: Resolver,
    con: Console,
    *,
    asn: bool = True,
    raw: bool = False,
    timeout: float = 10.0,
) -> dict:
    con.header(f"WHOIS \u00b7 {domain}")
    result = {"domain": await whois_domain(domain, timeout=timeout)}

    info = result["domain"]
    if info.get("error"):
        con.warn(info["error"])
    else:
        con.field("server", info["server"])
        for key in ("registrar", "created", "expires", "updated"):
            if info.get(key):
                con.field(key, info[key])
        if info["nameservers"]:
            con.field("nameservers", ", ".join(info["nameservers"]))
        if info["status"]:
            con.field("status", ", ".join(info["status"]))
        if raw:
            con.print()
            for line in info["raw"].splitlines():
                if line.strip():
                    con.note(line)
        else:
            # keep JSON payloads small unless the user explicitly asked for it
            info.pop("raw", None)

    if asn:
        try:
            ips = await resolver.all_ips(domain)
        except DNSQueryError:
            ips = []
        if ips:
            result["asn"] = []
            for ip in ips[:8]:
                entry = await asn_lookup(ip, resolver)
                result["asn"].append(entry)
                line = f"{ip:<39} AS{entry['asn'] or '?'} {entry['org'] or entry['prefix'] or ''}".rstrip()
                con.bullet(line)
    return result
