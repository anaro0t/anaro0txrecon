"""DNS record enumeration."""
from __future__ import annotations

from ..net import DNSQueryError, Resolver
from ..ui import Console

RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA", "CAA")


async def run(domain: str, resolver: Resolver, con: Console) -> dict:
    con.header(f"DNS \u00b7 {domain}")
    result: dict[str, list[str]] = {}
    for rtype in RECORD_TYPES:
        try:
            response = await resolver.query(domain, rtype)
        except DNSQueryError as exc:
            if con.verbose:
                con.warn(f"{rtype:<5} query failed ({exc})")
            result[rtype] = []
            continue
        values = response.get(rtype)
        result[rtype] = values
        for value in values:
            con.bullet(f"{con.paint('36', f'{rtype:<5}')} {value}")

    if not any(result.values()):
        con.warn(f"no records returned for {domain}")
    return result
