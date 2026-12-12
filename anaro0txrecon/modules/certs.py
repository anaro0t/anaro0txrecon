"""Certificate Transparency recon through crt.sh."""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.parse
import urllib.request

from ..net import USER_AGENT, Resolver
from ..ui import Console


def _fetch(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return b""  # crt.sh reports "no certificates" this way
        raise


async def fetch_certs(domain: str, *, timeout: float = 45.0, attempts: int = 3) -> list[dict]:
    query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    url = f"https://crt.sh/?{query}"
    last: Exception | None = None
    for attempt in range(attempts):
        try:
            raw = await asyncio.to_thread(_fetch, url, timeout)
            text = raw.decode("utf-8", "replace").strip()
            if not text:
                return []
            data = json.loads(text)
            return data if isinstance(data, list) else []
        except Exception as exc:  # crt.sh rate limits / 502s constantly
            last = exc
            penalty = 4.0 if "429" in str(exc) else 1.0
            if attempt + 1 < attempts:
                await asyncio.sleep(penalty * (attempt + 2))
    raise last if last else RuntimeError("crt.sh request failed")


def _clean_names(entries: list[dict]) -> list[str]:
    names: set[str] = set()
    for entry in entries:
        for key in ("name_value", "common_name"):
            value = entry.get(key) or ""
            for name in str(value).splitlines():
                name = name.strip().lower().lstrip("*.").rstrip(".")
                if name and "." in name:
                    names.add(name)
    return sorted(names)


async def fetch_names(domain: str, *, timeout: float = 45.0) -> list[str]:
    entries = await fetch_certs(domain, timeout=timeout)
    return _clean_names(entries)


async def run(
    domain: str,
    con: Console,
    *,
    limit: int = 300,
    verify: bool = False,
    resolver: Resolver | None = None,
    timeout: float = 45.0,
) -> dict:
    con.header(f"Certificates \u00b7 {domain}")
    try:
        entries = await fetch_certs(domain, timeout=timeout)
    except Exception as exc:
        con.warn(f"crt.sh request failed: {exc}")
        return {"domain": domain, "error": str(exc), "names": []}

    names = _clean_names(entries)
    scoped = [name for name in names if name == domain or name.endswith("." + domain)]
    if scoped:
        names = scoped
    con.field("certificates", len(entries))
    con.field("unique names", len(names))

    entry_by_name: dict[str, dict] = {}
    for entry in entries:
        issuer = entry.get("issuer_name") or ""
        for name in _clean_names([entry]):
            entry_by_name.setdefault(name, {"issuer": issuer.split("CN=")[-1].split(",")[0]})

    rows = []
    checked = names[:limit]
    if verify and resolver is not None:
        semaphore = asyncio.Semaphore(20)

        async def check(name: str) -> str:
            async with semaphore:
                try:
                    ips = await resolver.ips(name)
                except Exception:
                    ips = []
            return ", ".join(ips[:3]) if ips else "no dns"

        resolved = await asyncio.gather(*(check(name) for name in checked))
        for name, status in zip(checked, resolved):
            rows.append([name, entry_by_name.get(name, {}).get("issuer", ""), status])
        con.table(rows, headers=["NAME", "ISSUER", "DNS"])
        live = sum(1 for status in resolved if status != "no dns")
        con.ok(f"{live} of {len(checked)} certificate names resolve")
    else:
        for name in checked:
            rows.append([name, entry_by_name.get(name, {}).get("issuer", "")])
        con.table(rows, headers=["NAME", "ISSUER"])
        if len(names) > len(checked):
            con.note(f"... and {len(names) - len(checked)} more (raise --limit)")

    return {
        "domain": domain,
        "certificates": len(entries),
        "names": names,
        "issuers": sorted({item["issuer"] for item in entry_by_name.values() if item["issuer"]}),
    }
