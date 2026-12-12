"""Subdomain discovery: wordlist brute-force plus optional crt.sh names."""
from __future__ import annotations

import asyncio
import uuid
from pathlib import Path

from ..net import DNSQueryError, Resolver
from ..ui import Console

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
BUILTIN_WORDLIST = DATA_DIR / "subdomains.txt"


def load_wordlist(path: str | None) -> list[str]:
    source = Path(path) if path else BUILTIN_WORDLIST
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise SystemExit(f"cannot read wordlist {source}: {exc}") from exc
    words = []
    for line in lines:
        word = line.strip()
        if word and not word.startswith("#"):
            words.append(word.lower())
    return list(dict.fromkeys(words))


async def _wildcard_ips(domain: str, resolver: Resolver) -> set[str]:
    probes = [f"{uuid.uuid4().hex[:12]}.{domain}" for _ in range(3)]
    found: list[set[str]] = []
    for probe in probes:
        try:
            ips, _ = await resolver.lookup(probe)
        except DNSQueryError:
            continue
        if ips:
            found.append(set(ips))
    if not found:
        return set()
    union = set().union(*found)
    if len(found) >= 2 and set.intersection(*found):
        return set.intersection(*found)
    return union


async def run(
    domain: str,
    resolver: Resolver,
    con: Console,
    *,
    concurrency: int = 50,
    wordlist: str | None = None,
    passive: bool = False,
    show_wildcard: bool = False,
    timeout: float = 3.0,
) -> dict:
    con.header(f"Subdomains \u00b7 {domain}")

    try:
        wildcard = await _wildcard_ips(domain, resolver)
    except DNSQueryError:
        wildcard = set()
    if wildcard:
        con.warn(f"wildcard DNS detected \u2192 {', '.join(sorted(wildcard))}")
        if not show_wildcard:
            con.note("candidates resolving only to wildcard addresses are hidden (--show-wildcard to keep)")

    candidates: dict[str, str] = {}
    for word in load_wordlist(wordlist):
        if "*" in word or word == "":
            continue
        candidates[word] = "bruteforce"

    if passive:
        from .certs import fetch_names

        try:
            names = await fetch_names(domain, timeout=max(45.0, timeout * 5))
        except Exception as exc:  # network/JSON issues should not kill the scan
            con.warn(f"crt.sh lookup failed: {exc}")
            names = []
        for name in names:
            name = name.strip().lower().lstrip("*.")
            if name.endswith("." + domain) and name != domain:
                candidates[name[: -len(domain) - 1]] = "crt.sh"
        con.note(f"passive sources: {len(names)} names from crt.sh")

    total = len(candidates)
    con.note(f"probing {total} candidates with concurrency {concurrency}")

    semaphore = asyncio.Semaphore(max(1, concurrency))
    found: list[dict] = []
    done = 0

    async def check(label: str, source: str) -> None:
        nonlocal done
        host = f"{label}.{domain}"
        async with semaphore:
            try:
                ips, cnames = await resolver.lookup(host)
            except DNSQueryError:
                ips, cnames = [], []
        done += 1
        if not ips:
            return
        if wildcard and set(ips) <= wildcard and not cnames and not show_wildcard:
            return
        found.append({"host": host, "ips": ips, "cnames": cnames, "source": source})

    tasks = [asyncio.create_task(check(label, src)) for label, src in candidates.items()]
    if tasks:
        await asyncio.gather(*tasks)

    found.sort(key=lambda item: item["host"])
    if found:
        rows = [
            [item["host"], ", ".join(item["ips"][:4]) + (" \u2026" if len(item["ips"]) > 4 else ""), item["source"]]
            for item in found
        ]
        con.table(rows, headers=["HOST", "IP", "SOURCE"])
        con.ok(f"{len(found)} live subdomain(s) out of {total} candidates")
    else:
        con.warn("no subdomains found")

    return {"domain": domain, "wildcard": sorted(wildcard), "found": found}
