"""DNS record enumeration."""
from __future__ import annotations

import asyncio

from ..net import DNSQueryError, Resolver
from ..ui import Console

RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA", "CAA")


async def run(domain: str, resolver: Resolver, con: Console) -> dict:
    con.header(f"DNS \u00b7 {domain}")

    async def fetch(rtype: str) -> tuple[str, list[str], str]:
        try:
            response = await resolver.query(domain, rtype)
        except DNSQueryError as exc:
            return rtype, [], str(exc)
        return rtype, response.get(rtype), ""

    outcomes = await asyncio.gather(*(fetch(rtype) for rtype in RECORD_TYPES))

    result: dict[str, list[str]] = {}
    for rtype, values, error in outcomes:
        result[rtype] = values
        if error and con.verbose:
            con.warn(f"{rtype:<5} query failed ({error})")
        for value in values:
            con.bullet(f"{con.paint('36', f'{rtype:<5}')} {con.safe(value)}")

    if not any(result.values()):
        con.warn(f"no records returned for {domain}")
    return result
