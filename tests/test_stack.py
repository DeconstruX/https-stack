"""Tests for the HTTPS explainer's parsers and certificate logic.

Run with the project venv:

    ../neural-network/.venv/bin/python -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import stacklib  # noqa: E402


MINI_CERT = """\
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            01:02:03:04
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=US, O=Example CA, CN=Example Intermediate CA
        Validity
            Not Before: Jan 01 00:00:00 2025 GMT
            Not After : Jan 01 00:00:00 2030 GMT
        Subject: CN=www.example.com
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                ASN1 OID: prime256v1
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Subject Alternative Name:
                DNS:www.example.com, DNS:*.example.com
            X509v3 Key Usage: critical
                Digital Signature
            Authority Information Access:
                OCSP - URI:http://ocsp.example.test
            X509v3 CRL Distribution Points:
                URI:http://crl.example.test/a.crl
"""

DNS_TEXT = """\
; <<>> DiG 9.10.6 <<>> example.com A
;; global options: +cmd
example.com.\t\t272\tIN\tA\t172.66.147.243
example.com.\t\t272\tIN\tA\t104.20.23.154
example.com.\t\t130\tIN\tAAAA\t2606:4700:10::6814:179a
www.example.com.\t\t300\tIN\tCNAME\texample.com.
example.com.\t\t3600\tIN\tNS\thera.ns.cloudflare.com.
"""


class DnsTests(unittest.TestCase):
    def test_parse_answer_table(self):
        records = stacklib.parse_dns_table(DNS_TEXT)
        self.assertEqual(len(records), 5)
        self.assertEqual(records[0]["name"], "example.com")
        self.assertEqual(records[0]["ttl"], 272)
        self.assertEqual(records[0]["type"], "A")
        self.assertEqual(records[0]["value"], "172.66.147.243")
        # Comments and the dig preamble must not become records.
        self.assertFalse(any(r["name"].startswith(";") for r in records))

    def test_filter_by_type(self):
        records = stacklib.parse_dns_table(DNS_TEXT)
        self.assertEqual(len(stacklib.dns_records_by_type(records, "a")), 2)
        self.assertEqual(len(stacklib.dns_records_by_type(records, "AAAA")), 1)
        self.assertEqual(len(stacklib.dns_records_by_type(records, "CNAME")), 1)

    def test_bad_lines_are_ignored(self):
        records = stacklib.parse_dns_table("not a record\n;\n\n")
        self.assertEqual(records, [])


class TcpTests(unittest.TestCase):
    def test_syn_header(self):
        raw = stacklib.tcp_header_hex(49152, 443, 1000, 0, ["SYN"], window=64240)
        header = stacklib.parse_tcp_header(raw)
        self.assertEqual(header["src_port"], 49152)
        self.assertEqual(header["dst_port"], 443)
        self.assertEqual(header["seq"], 1000)
        self.assertEqual(header["ack"], 0)
        self.assertEqual(header["data_offset"], 5)
        self.assertEqual(header["header_bytes"], 20)
        self.assertIn("SYN", header["flags"])
        self.assertNotIn("ACK", header["flags"])
        self.assertEqual(header["window"], 64240)

    def test_ack_psh_header(self):
        raw = stacklib.tcp_header_hex(49152, 443, 1001, 5001, ["ACK", "PSH"])
        header = stacklib.parse_tcp_header(raw)
        self.assertEqual(header["ack"], 5001)
        self.assertCountEqual(header["flags"], ["ACK", "PSH"])

    def test_short_header_rejected(self):
        with self.assertRaises(ValueError):
            stacklib.parse_tcp_header("0011")


class TlsTests(unittest.TestCase):
    def test_client_hello_record(self):
        payload = "01" + "00002f" + "00" * 0x2f
        raw = stacklib.tls_record_hex(22, payload)
        record = stacklib.parse_tls_record(raw)
        self.assertEqual(record["content_type"], 22)
        self.assertEqual(record["content_type_name"], "handshake")
        self.assertEqual(record["handshake_type"], 1)
        self.assertEqual(record["handshake_type_name"], "client_hello")
        self.assertEqual(record["handshake_length"], 0x2f)
        self.assertEqual(record["legacy_version_name"], "TLS 1.2")
        self.assertFalse(record["encrypted"])

    def test_application_data_is_encrypted(self):
        raw = stacklib.tls_record_hex(23, "aa" * 24)
        record = stacklib.parse_tls_record(raw)
        self.assertEqual(record["content_type_name"], "application_data")
        self.assertTrue(record["encrypted"])
        self.assertEqual(record["length"], 24)
        self.assertNotIn("handshake_type", record)

    def test_bad_record(self):
        with self.assertRaises(ValueError):
            stacklib.parse_tls_record("160303")


class CertificateTests(unittest.TestCase):
    def test_parse_mini_cert(self):
        cert = stacklib.parse_cert_text(MINI_CERT)
        self.assertEqual(cert["subject"], "CN=www.example.com")
        self.assertEqual(cert["subject_cn"], "www.example.com")
        self.assertEqual(cert["issuer"], "C=US, O=Example CA, CN=Example Intermediate CA")
        self.assertEqual(cert["san"], ["www.example.com", "*.example.com"])
        self.assertFalse(cert["is_ca"])
        self.assertEqual(cert["curve"], "prime256v1")
        self.assertEqual(cert["not_before_iso"], "2025-01-01")
        self.assertEqual(cert["not_after_iso"], "2030-01-01")
        self.assertEqual(cert["ocsp"], "http://ocsp.example.test")
        self.assertTrue(cert["crl"].endswith(".crl"))

    def test_dates(self):
        dt = stacklib.parse_openssl_date("Nov 24 23:48:34 2026 GMT")
        self.assertEqual(dt, datetime(2026, 11, 24, 23, 48, 34, tzinfo=timezone.utc))
        now = datetime(2026, 11, 28, tzinfo=timezone.utc)
        left = stacklib.days_left(stacklib.parse_openssl_date("Nov 28 00:00:00 2027 GMT"), now)
        self.assertAlmostEqual(left, 365.0, places=1)

    def test_hostname_matching(self):
        self.assertTrue(stacklib.hostname_matches("example.com", "example.com"))
        self.assertTrue(stacklib.hostname_matches("*.example.com", "www.example.com"))
        self.assertFalse(stacklib.hostname_matches("*.example.com", "example.com"))
        self.assertFalse(stacklib.hostname_matches("*.example.com", "a.b.example.com"))
        self.assertFalse(stacklib.hostname_matches("www.*.com", "www.example.com"))
        self.assertTrue(stacklib.hostname_matches("example.com", "EXAMPLE.COM."))

    def test_real_chain_validates_at_capture_time(self):
        chain_path = ROOT / "data" / "chain.txt"
        if not chain_path.exists():
            self.skipTest("data/chain.txt not present")
        chain = stacklib.parse_chain_text(chain_path.read_text(encoding="utf-8"))
        self.assertEqual(len(chain), 4)
        self.assertEqual(chain[0]["subject_cn"], "example.com")
        self.assertEqual(chain[-1]["subject_cn"], "SSL.com TLS ECC Root CA 2022")
        now = datetime(2026, 11, 28, tzinfo=timezone.utc)
        anchors = [
            "C=US, O=SSL Corporation, CN=SSL.com TLS ECC Root CA 2022",
            "C=GB, ST=Greater Manchester, L=Salford, O=Comodo CA Limited, CN=AAA Certificate Services",
        ]
        result = stacklib.validate_chain(
            [dict(c) for c in chain], "example.com", now, anchors)
        self.assertTrue(result["ok"], result)
        self.assertTrue(all(c["ok"] for c in result["checks"]))


class HttpTests(unittest.TestCase):
    def test_request(self):
        raw = ("GET /a?x=1 HTTP/1.1\r\n"
               "Host: example.com\r\n"
               "X-Test: one\r\n"
               "X-Test: two\r\n"
               "\r\n")
        msg = stacklib.parse_http_message(raw)
        self.assertEqual(msg["kind"], "request")
        self.assertEqual(msg["method"], "GET")
        self.assertEqual(msg["target"], "/a?x=1")
        self.assertEqual(msg["protocol"], "HTTP/1.1")
        self.assertEqual(stacklib.header_first(msg, "HOST"), "example.com")
        self.assertEqual(msg["header_map"]["x-test"], ["one", "two"])

    def test_response_with_body(self):
        raw = ("HTTP/1.1 200 OK\r\n"
               "Content-Type: text/html; charset=utf-8\r\n"
               "Content-Length: 5\r\n"
               "\r\nhello")
        msg = stacklib.parse_http_message(raw)
        self.assertEqual(msg["kind"], "response")
        self.assertEqual(msg["status"], 200)
        self.assertEqual(msg["reason"], "OK")
        self.assertEqual(msg["body"], "hello")
        self.assertEqual(msg["body_bytes"], 5)
        self.assertEqual(stacklib.header_first(msg, "content-type"), "text/html; charset=utf-8")

    def test_malformed_header(self):
        with self.assertRaises(ValueError):
            stacklib.parse_http_message("GET / HTTP/1.1\r\nbroken\r\n\r\n")


if __name__ == "__main__":
    unittest.main()
