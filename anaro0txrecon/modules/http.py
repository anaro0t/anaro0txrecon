"""HTTP(S) probing: status, title, headers, technology hints, TLS details."""
from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin, urlsplit

from ..net import HttpResponse, http_get
from ..ui import Console

TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

HEADER_HINTS: dict[str, list[tuple[str, str]]] = {
    "server": [
        ("nginx", "nginx"),
        ("openresty", "openresty"),
        ("apache", "apache"),
        ("microsoft-iis", "iis"),
        ("cloudflare", "cloudflare"),
        ("caddy", "caddy"),
        ("litespeed", "litespeed"),
        ("gunicorn", "gunicorn"),
        ("envoy", "envoy"),
        ("awselb", "aws-elb"),
    ],
    "x-powered-by": [
        ("php", "php"),
        ("asp.net", "asp.net"),
        ("express", "express"),
        ("next.js", "next.js"),
        ("servlet", "java"),
        ("django", "django"),
    ],
    "x-generator": [("wordpress", "wordpress"), ("drupal", "drupal"), ("hugo", "hugo")],
    "via": [("cloudfront", "cloudfront"), ("varnish", "varnish"), ("google", "gws")],
}

COOKIE_HINTS = [
    ("wordpress", "wordpress"),
    ("wp-settings", "wordpress"),
    ("phpsessid", "php"),
    ("jsessionid", "java"),
    ("csrftoken", "django"),
    ("laravel_session", "laravel"),
    ("_shopify", "shopify"),
    ("_gh_sess", "github"),
    ("connect.sid", "express"),
]

BODY_HINTS = [
    ("wordpress", ("wp-content", "wp-includes")),
    ("drupal", ("drupal-settings", "sites/default/files")),
    ("joomla", ("/media/system/js/", "joomla")),
    ("magento", ("mage/cookies", "magento")),
    ("shopify", ("cdn.shopify.com",)),
    ("next.js", ("__next_data__", "_next/static")),
    ("react", ("react-dom", "data-reactroot")),
    ("vue", ("vue.js", "data-v-")),
    ("angular", ("ng-version", "angular.min.js")),
    ("jquery", ("jquery",)),
    ("bootstrap", ("bootstrap.min.css", "bootstrap.css")),
    ("cloudflare", ("cdnjs.cloudflare.com", "/cdn-cgi/")),
    ("google-analytics", ("googletagmanager.com", "google-analytics.com")),
    ("laravel", ("laravel", "csrf-token")),
    ("django", ("csrfmiddlewaretoken",)),
    ("rails", ("csrf-token", "rails")),
    ("ghost", ("ghost",)),
    ("wix", ("wix.com", "wixstatic.com")),
    ("squarespace", ("squarespace.com", "static1.squarespace.com")),
]


def _title(response: HttpResponse) -> str:
    match = TITLE_RE.search(response.body)
    if not match:
        return ""
    text = match.group(1).decode("utf-8", "replace")
    text = re.sub(r"\s+", " ", text).strip()
    return text[:120]


def _tech(response: HttpResponse) -> list[str]:
    found: list[str] = []
    for header, hints in HEADER_HINTS.items():
        value = response.header(header).lower()
        if not value:
            continue
        for needle, label in hints:
            if needle in value and label not in found:
                found.append(label)
    cookie_header = response.header("set-cookie").lower()
    for needle, label in COOKIE_HINTS:
        if needle in cookie_header and label not in found:
            found.append(label)
    lowered = response.text(120_000).lower()
    for label, needles in BODY_HINTS:
        if label in found:
            continue
        if any(needle in lowered for needle in needles):
            found.append(label)
    return found


async def probe(
    host: str,
    *,
    timeout: float = 8.0,
    follow: bool = True,
    allowed_hosts: set[str] | None = None,
) -> dict:
    base = host if "://" in host else f"https://{host}/"
    initial = urlsplit(base)
    if initial.scheme not in ("http", "https") or not initial.hostname or initial.username or initial.password:
        return {"host": host, "url": base, "status": 0, "title": "", "server": "",
                "content_type": "", "tech": [], "tls": {}, "chain": [],
                "elapsed": 0.0, "error": "unsupported or invalid URL"}
    permitted = {item.lower().rstrip(".") for item in (allowed_hosts or {initial.hostname})}
    response = await http_get(base, timeout=timeout)
    if response.error:
        fallback = f"http://{host}/" if "://" not in host else base.replace("https://", "http://", 1)
        response = await http_get(fallback, timeout=timeout)

    chain: list[dict] = []
    current = response
    seen: set[str] = set()
    while True:
        chain.append({"url": current.url, "status": current.status})
        if not follow or current.error or current.status not in (301, 302, 303, 307, 308):
            break
        location = current.header("location")
        if not location or len(chain) >= 5:
            break
        target = urljoin(current.url, location)
        parsed_target = urlsplit(target)
        target_host = (parsed_target.hostname or "").lower().rstrip(".")
        # Follow only HTTP(S) redirects to hosts explicitly present in this
        # probe batch. This avoids becoming an unrestricted redirect crawler.
        if (
            parsed_target.scheme not in ("http", "https")
            or not target_host
            or parsed_target.username
            or parsed_target.password
            or target_host not in permitted
        ):
            break
        if target in seen:
            break
        seen.add(target)
        current = await http_get(target, timeout=timeout)

    result = {
        "host": host,
        "url": current.url,
        "status": current.status,
        "title": _title(current) if not current.error else "",
        "server": current.header("server"),
        "content_type": current.header("content-type"),
        "tech": _tech(current) if not current.error else [],
        "tls": current.tls,
        "chain": chain,
        "elapsed": round(current.elapsed, 2),
        "error": current.error,
    }
    return result


async def run(
    hosts: list[str],
    con: Console,
    *,
    timeout: float = 8.0,
    concurrency: int = 10,
    follow: bool = True,
    max_hosts: int = 100,
) -> dict:
    con.header(f"HTTP \u00b7 {len(hosts)} host(s)")
    semaphore = asyncio.Semaphore(max(1, concurrency))
    results: list[dict] = []
    allowed_hosts = set()
    for item in hosts:
        parsed = urlsplit(item if "://" in item else f"https://{item}/")
        if parsed.hostname:
            allowed_hosts.add(parsed.hostname.lower().rstrip("."))

    async def worker(host: str) -> None:
        async with semaphore:
            try:
                results.append(await probe(
                    host, timeout=timeout, follow=follow, allowed_hosts=allowed_hosts
                ))
            except Exception as exc:  # never let one host kill the batch
                results.append({"host": host, "error": f"{type(exc).__name__}: {exc}"})

    selected_hosts = hosts[:max_hosts]
    host_iter = iter(selected_hosts)
    worker_count = min(max(1, concurrency), len(selected_hosts))

    async def bounded_worker() -> None:
        while True:
            try:
                host = next(host_iter)
            except StopIteration:
                return
            await worker(host)

    if worker_count:
        await asyncio.gather(*(bounded_worker() for _ in range(worker_count)))
    results.sort(key=lambda item: item["host"])

    for result in results:
        host = con.safe(result["host"])
        if result.get("error"):
            con.bullet(
                f"{con.paint('90', host.ljust(32))} {con.paint('31', 'error')} {con.safe(result['error'])}"
            )
            continue
        status = con.status(result["status"])
        line = f"{status} {con.paint('1', con.safe(result['url']))}"
        if result["title"]:
            dash = con.paint("90", "\u2014")
            line += f"  {dash} {con.safe(result['title'])}"
        con.bullet(line)
        details = []
        if result["server"]:
            details.append(f"server={con.safe(result['server'])}")
        if result["tech"]:
            details.append("tech=" + ", ".join(con.safe(t) for t in result["tech"]))
        if result["tls"]:
            cert = result["tls"]
            tls_bits = [
                con.safe(cert.get("subject", "")),
                con.safe(cert.get("issuer", "")),
                con.safe(cert.get("not_after", "")),
            ]
            details.append("tls=" + "/".join(bit for bit in tls_bits if bit))
        if len(result["chain"]) > 1:
            hops = " \u2192 ".join(f"{hop['status']}" for hop in result["chain"])
            details.append(f"chain={hops}")
        if details:
            con.note("    " + "  \u00b7  ".join(details))

    return {"hosts": hosts[:max_hosts], "results": results}
