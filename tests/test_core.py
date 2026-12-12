"""Offline unit tests: no network access required."""
from __future__ import annotations

import json
import struct
import unittest

from anaro0txrecon import net
from anaro0txrecon.cli import normalize_target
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

    def test_ranges_and_dedup(self) -> None:
        ports = [port for port, _ in parse_ports("22,80-82,80")]
        self.assertEqual(ports, [22, 80, 81, 82])
        self.assertEqual(dict(parse_ports("80-81"))[80], "http")

    def test_invalid(self) -> None:
        with self.assertRaises(SystemExit):
            parse_ports("80-nope")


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


class TargetTests(unittest.TestCase):
    def test_forms(self) -> None:
        self.assertEqual(normalize_target("https://Example.COM/path?q=1"), "example.com")
        self.assertEqual(normalize_target("example.com:8443"), "example.com")
        self.assertEqual(normalize_target("user@example.com"), "example.com")
        self.assertEqual(normalize_target("example.com."), "example.com")

    def test_invalid(self) -> None:
        with self.assertRaises(SystemExit):
            normalize_target("not a domain")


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
