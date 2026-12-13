"""Wayback Machine (CDX API) historical URL recon."""
from __future__ import annotations

import asyncio
import json
import urllib.parse
import urllib.request
from collections import Counter

from ..net import USER_AGENT
from ..ui import Console


def _fetch(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


async def _json(url: str, timeout: float, attempts: int = 2):
    last: Exception | None = None
    for attempt in range(attempts):
        try:
            raw = await asyncio.to_thread(_fetch, url, timeout)
            return json.loads(raw.decode("utf-8", "replace"))
        except Exception as exc:  # retry CDX timeouts / 5xx
            last = exc
            if attempt + 1 < attempts:
                await asyncio.sleep(1.5 * (attempt + 1))
    raise last if last else RuntimeError("wayback request failed")


async def run(domain: str, con: Console, *, limit: int = 200, timeout: float = 90.0) -> dict:
    con.header(f"Wayback \u00b7 {domain}")
    params = {
        "url": f"{domain}/*",
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype",
        "collapse": "urlkey",
        "limit": str(limit),
        "filter": "statuscode:200",
    }
    url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(params)
    con.note("querying the CDX index (can take up to a minute for popular domains)")
    try:
        rows = await _json(url, timeout)
    except Exception as exc:
        con.warn(f"CDX request failed: {exc}")
        con.note("the Wayback CDX API is rate limited; retry later or lower --limit")
        return {"domain": domain, "error": str(exc), "urls": []}

    if not rows or len(rows) < 2:
        con.warn("no archived URLs returned")
        return {"domain": domain, "count": 0, "urls": []}

    header, *data_rows = rows
    if not isinstance(header, list) or "original" not in header:
        header = ["timestamp", "original", "statuscode", "mimetype"]
    index = {name: position for position, name in enumerate(header)}

    urls: list[dict] = []
    for row in data_rows:
        if not isinstance(row, list):
            continue
        try:
            urls.append(
                {
                    "timestamp": row[index.get("timestamp", 0)],
                    "url": row[index.get("original", 1)],
                    "status": row[index.get("statuscode", 2)] if len(row) > 2 else "",
                    "mimetype": row[index.get("mimetype", 3)] if len(row) > 3 else "",
                }
            )
        except IndexError:
            continue

    timestamps = [item["timestamp"] for item in urls if item.get("timestamp")]
    con.field("archived urls", len(urls))
    if timestamps:
        con.field("first snapshot", timestamps[0])
        con.field("last snapshot", timestamps[-1])

    extensions: Counter[str] = Counter()
    for item in urls:
        path = urllib.parse.urlsplit(item["url"]).path
        tail = path.rsplit("/", 1)[-1]
        ext = tail.rsplit(".", 1)[-1].lower() if "." in tail else "(none)"
        extensions[ext if len(ext) <= 8 else "(none)"] += 1
    if extensions:
        top = ", ".join(f"{ext} x{count}" for ext, count in extensions.most_common(8))
        con.field("extensions", top)

    for item in urls[:15]:
        con.bullet(con.paint("90", con.safe(item["timestamp"])) + "  " + con.safe(item["url"]))
    if len(urls) > 15:
        con.note(f"... and {len(urls) - 15} more (use --json / -o to keep them all)")

    return {"domain": domain, "count": len(urls), "urls": urls}
