"""Low-level networking used by every module.

Stdlib only on purpose: a small DNS wire-protocol client, a TCP banner grabber,
raw HTTP/1.1 over asyncio and a best-effort TLS certificate reader.
"""
from __future__ import annotations

import asyncio
import datetime
import ipaddress
import random
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import __version__

USER_AGENT = f"anaro0txrecon/{__version__} (+https://github.com/anaro0t/anaro0txrecon)"

QTYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "CAA": 257,
}
TYPE_NAMES = {v: k for k, v in QTYPES.items()}


class DNSQueryError(RuntimeError):
    """Raised when every configured resolver failed for a query."""


@dataclass
class DNSRecord:
    name: str
    rtype: str
    value: str
    ttl: int = 0


@dataclass
class DNSResponse:
    rcode: int = 0
    truncated: bool = False
    records: list[DNSRecord] = field(default_factory=list)

    def get(self, rtype: str) -> list[str]:
        return [r.value for r in self.records if r.rtype == rtype]


# ---------------------------------------------------------------------------
# DNS wire format
# ---------------------------------------------------------------------------
def _encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    out = bytearray()
    for label in name.split("."):
        try:
            raw = label.encode("idna")
        except UnicodeError:
            raw = label.encode("utf-8")
        if not raw or len(raw) > 63:
            raise ValueError(f"invalid DNS label in {name!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _build_query(qid: int, name: str, qtype: int) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1
    return header + _encode_name(name) + struct.pack("!HH", qtype, 1)


def _read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    next_offset = offset
    hops = 0
    while True:
        if offset >= len(packet):
            raise ValueError("truncated name")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            hops += 1
            if hops > 32:
                raise ValueError("compression loop")
            continue
        if length == 0:
            offset += 1
            break
        offset += 1
        labels.append(packet[offset : offset + length].decode("latin-1"))
        offset += length
    return ".".join(labels), (next_offset if jumped else offset)


def _rdata_value(rtype: int, rdata: bytes, packet: bytes, rdata_off: int) -> str:
    if rtype == 1 and len(rdata) == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and len(rdata) == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):
        name, _ = _read_name(packet, rdata_off)
        return name
    if rtype == 15 and len(rdata) >= 3:
        pref = struct.unpack("!H", rdata[:2])[0]
        name, _ = _read_name(packet, rdata_off + 2)
        return f"{pref} {name or '.'}"
    if rtype == 16:
        chunks: list[str] = []
        i = 0
        while i < len(rdata):
            size = rdata[i]
            i += 1
            chunks.append(rdata[i : i + size].decode("utf-8", "replace"))
            i += size
        return "".join(chunks)
    if rtype == 6:
        mname, off = _read_name(packet, rdata_off)
        rname, off = _read_name(packet, off)
        if off + 20 <= len(packet):
            serial = struct.unpack("!I", packet[off : off + 4])[0]
            return f"{mname} {rname} serial={serial}"
        return f"{mname} {rname}"
    if rtype == 33 and len(rdata) >= 7:
        prio, weight, port = struct.unpack("!HHH", rdata[:6])
        target, _ = _read_name(packet, rdata_off + 6)
        return f"{prio} {weight} {port} {target}"
    if rtype == 257 and len(rdata) >= 2:
        flags = rdata[0]
        taglen = rdata[1]
        tag = rdata[2 : 2 + taglen].decode("ascii", "replace")
        value = rdata[2 + taglen :].decode("utf-8", "replace")
        return f'{flags} {tag} "{value}"'
    return rdata.hex()


def _parse_response(packet: bytes, qid: int) -> DNSResponse:
    if len(packet) < 12:
        raise ValueError("short DNS packet")
    rid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if rid != qid:
        raise ValueError("DNS id mismatch")

    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(packet, offset)
        offset += 4

    records: list[DNSRecord] = []
    for _ in range(ancount):
        try:
            name, offset = _read_name(packet, offset)
            rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", packet[offset : offset + 10])
        except (ValueError, struct.error):
            break
        offset += 10
        rdata_off = offset
        if offset + rdlen > len(packet):
            break
        rdata = packet[offset : offset + rdlen]
        offset += rdlen
        try:
            value = _rdata_value(rtype, rdata, packet, rdata_off)
        except (ValueError, struct.error):
            continue
        records.append(DNSRecord(name, TYPE_NAMES.get(rtype, str(rtype)), value, ttl))

    return DNSResponse(flags & 0xF, bool(flags & 0x0200), records)


class _UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, qid: int):
        self.qid = qid
        self.future = asyncio.get_running_loop().create_future()

    def datagram_received(self, data: bytes, addr) -> None:
        try:
            response = _parse_response(data, self.qid)
        except ValueError:
            return
        if not self.future.done():
            self.future.set_result(response)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


class DNSClient:
    """Minimal recursive DNS client speaking UDP with a TCP fallback."""

    def __init__(self, servers: list[str], timeout: float = 3.0, attempts: int = 2):
        self.servers = servers
        self.timeout = timeout
        self.attempts = max(1, attempts)

    async def query(self, name: str, rtype: str) -> DNSResponse:
        qtype = QTYPES[rtype]
        last: Exception | None = None
        for _ in range(self.attempts):
            for server in self.servers:
                try:
                    response = await self._udp(server, name, qtype)
                    if response.truncated:
                        try:
                            response = await self._tcp(server, name, qtype)
                        except (OSError, asyncio.TimeoutError):
                            pass
                except (OSError, asyncio.TimeoutError, ValueError) as exc:
                    last = exc
                    continue
                if response.rcode in (0, 3):
                    return response
                last = DNSQueryError(f"rcode {response.rcode} from {server}")
        raise DNSQueryError(str(last) if last else "no resolver answered")

    async def _udp(self, server: str, name: str, qtype: int) -> DNSResponse:
        loop = asyncio.get_running_loop()
        qid = random.randint(0, 0xFFFF)
        proto = _UDPProtocol(qid)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: proto, remote_addr=(server, 53)
        )
        try:
            transport.sendto(_build_query(qid, name, qtype))
            return await asyncio.wait_for(proto.future, self.timeout)
        finally:
            transport.close()

    async def _tcp(self, server: str, name: str, qtype: int) -> DNSResponse:
        qid = random.randint(0, 0xFFFF)
        packet = _build_query(qid, name, qtype)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 53), self.timeout)
        try:
            writer.write(struct.pack("!H", len(packet)) + packet)
            await asyncio.wait_for(writer.drain(), self.timeout)
            header = await asyncio.wait_for(reader.readexactly(2), self.timeout)
            size = struct.unpack("!H", header)[0]
            data = await asyncio.wait_for(reader.readexactly(size), self.timeout)
            return _parse_response(data, qid)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class Resolver:
    """High-level resolver with CNAME following and a system fallback."""

    DEFAULT_SERVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

    def __init__(
        self,
        servers: list[str] | None = None,
        timeout: float = 3.0,
        attempts: int = 2,
        system: bool = False,
    ):
        self.servers = servers or list(self.DEFAULT_SERVERS)
        self.timeout = timeout
        self.system = system
        self.client = DNSClient(self.servers, timeout, attempts)

    async def query(self, name: str, rtype: str) -> DNSResponse:
        if self.system and rtype in ("A", "AAAA"):
            return await self._system(name, rtype)
        return await self.client.query(name, rtype)

    async def values(self, name: str, rtype: str) -> list[str]:
        response = await self.query(name, rtype)
        return response.get(rtype)

    async def ips(self, name: str, rtype: str = "A", depth: int = 0) -> list[str]:
        response = await self.query(name, rtype)
        answers = response.get(rtype)
        if not answers and depth < 3:
            cnames = response.get("CNAME")
            if cnames:
                return await self.ips(cnames[-1], rtype, depth + 1)
        return sorted(set(answers))

    async def lookup(self, name: str) -> tuple[list[str], list[str]]:
        """Return (ipv4 addresses, cname chain) for a hostname."""
        response = await self.query(name, "A")
        ips = response.get("A")
        cnames = response.get("CNAME")
        if not ips and cnames:
            try:
                ips = await self.ips(cnames[-1])
            except DNSQueryError:
                ips = []
        return sorted(set(ips)), cnames

    async def all_ips(self, name: str) -> list[str]:
        out: set[str] = set()
        for rtype in ("A", "AAAA"):
            try:
                out.update(await self.ips(name, rtype))
            except DNSQueryError:
                pass
        if not out:
            try:
                out.update((await self._system(name, "A")).get("A"))
            except Exception:
                pass
        return sorted(out)

    async def reverse(self, ip: str) -> str | None:
        try:
            pointer = ipaddress.ip_address(ip).reverse_pointer
        except ValueError:
            return None
        try:
            names = await self.values(pointer, "PTR")
        except DNSQueryError:
            return None
        return names[0] if names else None

    async def _system(self, name: str, rtype: str) -> DNSResponse:
        loop = asyncio.get_running_loop()
        family = socket.AF_INET if rtype == "A" else socket.AF_INET6
        try:
            infos = await loop.getaddrinfo(name, None, family=family, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return DNSResponse(3, False, [])
        values = sorted({info[4][0] for info in infos})
        return DNSResponse(0, False, [DNSRecord(name, rtype, v) for v in values])


# ---------------------------------------------------------------------------
# TCP helpers
# ---------------------------------------------------------------------------
TEXT_PORTS = {21, 22, 23, 25, 110, 143, 220, 465, 587, 993, 995, 3306, 5432, 6379, 27017}


async def tcp_banner(
    host: str, port: int, timeout: float = 2.0, grab: bool = True
) -> str | None:
    """Open a TCP connection. Returns None if closed/filtered, else a banner."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    banner = ""
    try:
        if grab and port in TEXT_PORTS:
            try:
                raw = await asyncio.wait_for(reader.read(256), min(1.0, timeout))
                if raw:
                    banner = raw.decode("utf-8", "replace").strip().splitlines()[0][:120]
            except (asyncio.TimeoutError, OSError):
                pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    return banner


# ---------------------------------------------------------------------------
# HTTP/1.1
# ---------------------------------------------------------------------------
@dataclass
class HttpResponse:
    url: str
    status: int = 0
    reason: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str = ""
    elapsed: float = 0.0
    tls: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return 0 < self.status < 400

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def text(self, limit: int = 200_000) -> str:
        charset = "utf-8"
        content_type = self.header("content-type")
        marker = "charset="
        if marker in content_type.lower():
            charset = content_type.lower().split(marker, 1)[1].split(";")[0].strip().strip('"') or "utf-8"
        try:
            return self.body[:limit].decode(charset, "replace")
        except LookupError:
            return self.body[:limit].decode("utf-8", "replace")


async def http_get(
    url: str,
    timeout: float = 8.0,
    max_body: int = 200_000,
    user_agent: str = USER_AGENT,
) -> HttpResponse:
    started = time.perf_counter()
    parts = urlsplit(url)
    host = parts.hostname
    if not host:
        return HttpResponse(url, error="invalid URL", elapsed=time.perf_counter() - started)
    scheme = parts.scheme or "http"
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    context = None
    if scheme == "https":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host, port, ssl=context, server_hostname=host if context else None
            ),
            timeout,
        )
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return HttpResponse(url, error=detail, elapsed=time.perf_counter() - started)

    response = HttpResponse(url)
    host_header = host
    if ":" in host_header:
        host_header = f"[{host_header}]"
    if parts.port and parts.port != (443 if scheme == "https" else 80):
        host_header += f":{parts.port}"
    try:
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: {user_agent}\r\n"
            "Accept: */*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(request.encode("latin-1", "replace"))
        await asyncio.wait_for(writer.drain(), timeout)

        head = await asyncio.wait_for(_read_head(reader), timeout)
        raw_head, _, rest = head.partition(b"\r\n\r\n")
        response.status, response.reason, response.headers = _parse_head(raw_head)

        body = bytearray(rest)
        content_length = 0
        try:
            content_length = int(response.headers.get("content-length", "0") or 0)
        except ValueError:
            content_length = 0
        while len(body) < max_body:
            if content_length and len(body) >= content_length:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(8192), min(timeout, 4.0))
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            body += chunk
        raw_body = bytes(body[:max_body])
        if "chunked" in response.headers.get("transfer-encoding", "").lower():
            raw_body = _dechunk(raw_body, max_body)
        response.body = raw_body

        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is not None:
            response.tls = cert_summary(ssl_object)
    except asyncio.TimeoutError:
        response.error = "timeout"
    except (OSError, ValueError) as exc:
        response.error = f"{type(exc).__name__}: {exc}"
    finally:
        response.elapsed = time.perf_counter() - started
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    return response


def _dechunk(data: bytes, limit: int = 200_000) -> bytes:
    """Decode a chunked transfer-encoded body (best effort)."""
    out = bytearray()
    index = 0
    while index < len(data) and len(out) < limit:
        line_end = data.find(b"\r\n", index)
        if line_end < 0:
            break
        size_text = data[index:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            break
        index = line_end + 2
        if size == 0:
            break
        out += data[index : index + size]
        index += size + 2
    return bytes(out[:limit])


async def _read_head(reader: asyncio.StreamReader, limit: int = 65_536) -> bytes:
    buffer = b""
    while b"\r\n\r\n" not in buffer and len(buffer) < limit:
        chunk = await reader.read(4096)
        if not chunk:
            break
        buffer += chunk
    return buffer


def _parse_head(raw: bytes) -> tuple[int, str, dict[str, str]]:
    lines = raw.decode("latin-1", "replace").split("\r\n")
    status = 0
    reason = ""
    if lines and lines[0].startswith("HTTP/"):
        pieces = lines[0].split(" ", 2)
        if len(pieces) > 1:
            try:
                status = int(pieces[1])
            except ValueError:
                status = 0
        if len(pieces) > 2:
            reason = pieces[2]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        key = name.strip().lower()
        value = value.strip()
        if key in headers:
            headers[key] = f"{headers[key]}, {value}"
        else:
            headers[key] = value
    return status, reason, headers


# ---------------------------------------------------------------------------
# TLS certificate details (best effort, DER heuristics - no cryptography lib)
# ---------------------------------------------------------------------------
_CN_OID = b"\x06\x03\x55\x04\x03"
_STRING_TAGS = {0x0C, 0x13, 0x16, 0x14, 0x1E}


def _tlv_text(der: bytes, index: int) -> str | None:
    if index + 2 > len(der):
        return None
    tag = der[index]
    length = der[index + 1]
    start = index + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or start + count > len(der):
            return None
        length = int.from_bytes(der[start : start + count], "big")
        start += count
    if tag not in _STRING_TAGS:
        return None
    return der[start : start + length].decode("utf-8", "replace")


def _cert_times(der: bytes) -> list[datetime.datetime]:
    found: list[datetime.datetime] = []
    window = der[:1024]
    for marker in (b"\x17\x0d", b"\x18\x0f"):
        index = 0
        while True:
            pos = window.find(marker, index)
            if pos < 0:
                break
            size = 13 if marker[1] == 13 else 15
            raw = window[pos + 2 : pos + 2 + size]
            if len(raw) == size and raw.endswith(b"Z"):
                try:
                    if size == 13:
                        found.append(datetime.datetime.strptime(raw.decode(), "%y%m%d%H%M%SZ"))
                    else:
                        found.append(datetime.datetime.strptime(raw.decode(), "%Y%m%d%H%M%SZ"))
                except ValueError:
                    pass
            index = pos + 2
    found.sort()
    return found


def cert_summary(ssl_object) -> dict[str, str]:
    try:
        der = ssl_object.getpeercert(binary_form=True)
    except (ValueError, ssl.SSLError):
        return {}
    if not der:
        return {}

    info: dict[str, str] = {}
    common_names: list[str] = []
    index = 0
    while len(common_names) < 2:
        pos = der.find(_CN_OID, index)
        if pos < 0:
            break
        text = _tlv_text(der, pos + len(_CN_OID))
        if text:
            common_names.append(text)
        index = pos + len(_CN_OID)
    if common_names:
        info["issuer"] = common_names[0]
    if len(common_names) > 1:
        info["subject"] = common_names[1]

    times = _cert_times(der)
    if times:
        info["not_before"] = times[0].strftime("%Y-%m-%d")
        if len(times) > 1:
            info["not_after"] = times[1].strftime("%Y-%m-%d")
    return info
