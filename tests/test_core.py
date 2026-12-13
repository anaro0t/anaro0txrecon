"""Offline unit tests: no network access required (localhost only)."""
from __future__ import annotations

import asyncio
import json
import struct
import unittest

from anaro0txrecon import net, ui
from anaro0txrecon.cli import normalize_target
from anaro0txrecon.modules.certs import _clean_names
from anaro0txrecon.modules.http import probe
from anaro0txrecon.modules.ports import parse_ports
from anaro0txrecon.modules.subdomains import load_wordlist


def _answer_packet(qid: int, name: str, records: list[bytes]) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, len(records), 0, 0)
    question = net._encode_name(name) + struct.pack("!HH", 1, 1)
    return header + question + b"".join(records)


class DNSTests(unittest.TestCase):
    def test_encode_name(self) -> None:
        self.assertEqual(net._encode_name("a.example.com"), b"\x01a\x07example\x03com\x00")

    def test_parse_a_record(self) -> None:
        owner = net._encode_name("example.com")
        record = owner + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
        response = net._parse_response(_answer_packet(0x1234, "example.com", [record]), 0x1234)
        self.assertEqual(response.get("A"), ["93.184.216.34"])

    def test_parse_txt_and_mx(self) -> None:
        txt = net._build_query(1, "example.com", 16)
        # rebuild a response reusing the question section from the query
        question = txt[12:]
        qid = 77
        txt_rdata = b"\x0bv=spf1 -all"
        txt_record = net._encode_name("example.com") + struct.pack(
            "!HHIH", 16, 1, 60, len(txt_rdata)
        ) + txt_rdata
        mx_rdata = struct.pack("!H", 10) + net._encode_name("mail.example.com")
        mx_record = net._encode_name("example.com") + struct.pack(
            "!HHIH", 15, 1, 60, len(mx_rdata)
        ) + mx_rdata
        packet = struct.pack("!HHHHHH", qid, 0x8180, 1, 2, 0, 0) + question + txt_record + mx_record
        response = net._parse_response(packet, qid)
        self.assertEqual(response.get("TXT"), ["v=spf1 -all"])
        self.assertEqual(response.get("MX"), ["10 mail.example.com"])

    def test_bad_id_rejected(self) -> None:
        with self.assertRaises(ValueError):
            net._parse_response(_answer_packet(1, "example.com", []), 2)


class PortTests(unittest.TestCase):
    def test_named_specs(self) -> None:
        self.assertEqual(len(parse_ports("top20")), 20)
        self.assertEqual(len(parse_ports("top100")), 100)
        self.assertEqual(len(parse_ports("all")), 1024)
        self.assertEqual(len(parse_ports("full")), 65535)

    def test_ranges_and_dedup(self) -> None:
        ports = [port for port, _ in parse_ports("22,80-82,80")]
        self.assertEqual(ports, [22, 80, 81, 82])
        self.assertEqual(dict(parse_ports("80-81"))[80], "http")

    def test_invalid(self) -> None:
        for spec in ("80-nope", "0", "65536", "9000-8000", "80,"):
            with self.subTest(spec=spec):
                with self.assertRaises(SystemExit):
                    parse_ports(spec)


class HTTPTests(unittest.TestCase):
    def test_parse_head(self) -> None:
        status, reason, headers = net._parse_head(
            b"HTTP/1.1 301 Moved Permanently\r\n"
            b"Location: https://example.com/\r\n"
            b"Set-Cookie: a=1\r\n"
            b"Set-Cookie: b=2"
        )
        self.assertEqual(status, 301)
        self.assertEqual(reason, "Moved Permanently")
        self.assertEqual(headers["location"], "https://example.com/")
        self.assertEqual(headers["set-cookie"], "a=1, b=2")

    def test_parse_head_bad_status(self) -> None:
        status, reason, headers = net._parse_head(b"garbage\r\nX: y")
        self.assertEqual(status, 0)
        self.assertEqual(reason, "")
        self.assertEqual(headers, {"x": "y"})

    def test_dechunk(self) -> None:
        raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        self.assertEqual(net._dechunk(raw), b"hello world")

    def test_dechunk_garbage(self) -> None:
        self.assertEqual(net._dechunk(b"not a chunked body"), b"")

    def test_sanitize_strips_control_characters(self) -> None:
        clean = ui.sanitize("a\x1b[31mb\x00c")
        self.assertNotIn("\x1b", clean)
        self.assertNotIn("\x00", clean)
        self.assertEqual(clean, "a [31mb c")


class HTTPIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_chunked_body_decoded(self) -> None:
        async def handle(reader, writer):
            await reader.read(1024)
            body = b"<html><title>Chunk Test</title>hello</html>"
            out = (
                b"HTTP/1.1 200 OK\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Content-Type: text/html\r\n"
                b"Connection: close\r\n\r\n"
            )
            for i in range(0, len(body), 5):
                chunk = body[i : i + 5]
                out += f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n"
            out += b"0\r\n\r\n"
            writer.write(out)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            result = await net.http_get(f"http://127.0.0.1:{port}/", timeout=5)
        finally:
            server.close()
            await server.wait_closed()

        self.assertEqual(result.status, 200)
        self.assertIn(b"<title>Chunk Test</title>", result.body)
        self.assertNotIn(b"\r\n5\r\n", result.body)

    async def test_redirect_outside_allowed_hosts_is_not_followed(self) -> None:
        requested: list[bytes] = []
        port = 0

        async def handle(reader, writer):
            request = await reader.read(1024)
            requested.append(request.split(b" ", 2)[1])
            writer.write(
                b"HTTP/1.1 302 Found\\r\\n"
                b"Location: http://example.org/outside\\r\\n"
                b"Content-Length: 0\\r\\nConnection: close\\r\\n\\r\\n"
            )
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            result = await probe(
                f"http://127.0.0.1:{port}/",
                timeout=5,
                allowed_hosts={"127.0.0.1"},
            )
        finally:
            server.close()
            await server.wait_closed()

        self.assertEqual(result["status"], 302)
        self.assertEqual(len(result["chain"]), 1)
        self.assertEqual(requested, [b"/"])

    async def test_redirect_chain_and_title(self) -> None:
        async def handle(reader, writer):
            request = await reader.read(1024)
            path = request.split(b" ", 2)[1]
            if path == b"/":
                writer.write(
                    b"HTTP/1.1 302 Found\r\nLocation: /next\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            else:
                body = b"<html><title>Next Page</title></html>"
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            result = await probe(f"http://127.0.0.1:{port}/", timeout=5)
        finally:
            server.close()
            await server.wait_closed()

        self.assertEqual(result["status"], 200)
        self.assertEqual(result["title"], "Next Page")
        self.assertEqual([hop["status"] for hop in result["chain"]], [302, 200])


class TargetTests(unittest.TestCase):
    def test_forms(self) -> None:
        self.assertEqual(normalize_target("https://Example.COM/path?q=1"), "example.com")
        self.assertEqual(normalize_target("example.com:8443"), "example.com")
        self.assertEqual(normalize_target("user@example.com"), "example.com")
        self.assertEqual(normalize_target("example.com."), "example.com")

    def test_ipv6(self) -> None:
        self.assertEqual(normalize_target("[2001:db8::1]:8443"), "2001:db8::1")
        self.assertEqual(normalize_target("2001:db8::1"), "2001:db8::1")

    def test_idn(self) -> None:
        self.assertEqual(normalize_target("münchen.de"), "xn--mnchen-3ya.de")

    def test_invalid(self) -> None:
        with self.assertRaises(SystemExit):
            normalize_target("not a domain")


class CertTests(unittest.TestCase):
    def test_clean_names(self) -> None:
        entries = [
            {"name_value": "*.Example.com\nwww.example.com", "common_name": "example.com"}
        ]
        self.assertEqual(_clean_names(entries), ["example.com", "www.example.com"])


class WordlistTests(unittest.TestCase):
    def test_builtin_wordlist(self) -> None:
        words = load_wordlist(None)
        self.assertIn("www", words)
        self.assertGreater(len(words), 150)


class JSONTests(unittest.TestCase):
    def test_response_serialisable(self) -> None:
        response = net.DNSResponse(0, False, [net.DNSRecord("example.com", "A", "1.2.3.4")])
        json.dumps({"records": [record.__dict__ for record in response.records]})


if __name__ == "__main__":
    unittest.main()
