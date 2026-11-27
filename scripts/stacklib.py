"""Small, dependency-free parsers used by the HTTPS explainer.

Everything here works on text or bytes that were captured earlier with
openssl / dig / curl.  No network access is required to run the builders or
the tests.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def parse_dns_table(text):
    """Parse ``dig +noall +answer`` style lines.

    Returns a list of dicts with name, ttl, rtype, value.  Comments, question
    sections and blank lines are ignored.  Both absolute (trailing dot) and
    relative names are accepted.
    """
    records = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split()
        if "IN" not in parts:
            continue
        i = parts.index("IN")
        if i < 1 or i + 2 >= len(parts):
            continue
        try:
            ttl = int(parts[i - 1])
        except ValueError:
            continue
        name = parts[0].rstrip(".")
        rtype = parts[i + 1].upper()
        value = " ".join(parts[i + 2:]).strip()
        records.append(
            {"name": name, "ttl": ttl, "type": rtype, "value": value}
        )
    return records


def dns_records_by_type(records, rtype):
    rtype = rtype.upper()
    return [r for r in records if r["type"] == rtype]


# --------------------------------------------------------------------------
# TCP
# --------------------------------------------------------------------------

TCP_FLAGS = [
    (0x100, "NS"),
    (0x080, "CWR"),
    (0x040, "ECE"),
    (0x020, "URG"),
    (0x010, "ACK"),
    (0x008, "PSH"),
    (0x004, "RST"),
    (0x002, "SYN"),
    (0x001, "FIN"),
]


def hex_to_bytes(value):
    """Accept '0x..', 'aa:bb', 'aa bb' or a plain hex string."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    cleaned = re.sub(r"0x|[\s:]", "", str(value)).strip()
    if len(cleaned) % 2:
        raise ValueError("hex string must have an even number of digits")
    return bytes.fromhex(cleaned)


def parse_tcp_header(data):
    """Decode the fixed 20-byte TCP header (options are not decoded)."""
    raw = hex_to_bytes(data)
    if len(raw) < 20:
        raise ValueError("a TCP header needs at least 20 bytes")
    (src_port, dst_port, seq, ack, offset_flags, window,
     checksum, urgent) = (
        int.from_bytes(raw[0:2], "big"),
        int.from_bytes(raw[2:4], "big"),
        int.from_bytes(raw[4:8], "big"),
        int.from_bytes(raw[8:12], "big"),
        int.from_bytes(raw[12:14], "big"),
        int.from_bytes(raw[14:16], "big"),
        int.from_bytes(raw[16:18], "big"),
        int.from_bytes(raw[18:20], "big"),
    )
    data_offset = (offset_flags >> 12) & 0xF
    flag_bits = offset_flags & 0x1FF
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "data_offset": data_offset,
        "header_bytes": data_offset * 4,
        "flags": [name for bit, name in TCP_FLAGS if flag_bits & bit],
        "window": window,
        "checksum": checksum,
        "urgent": urgent,
        "payload_bytes": max(0, len(raw) - data_offset * 4),
    }


def tcp_header_hex(src_port, dst_port, seq, ack, flags, window=64240,
                   data_offset=5, checksum=0, urgent=0):
    """Build a 20-byte TCP header as hex (used by tests and examples)."""
    bits = data_offset << 12
    for bit, name in TCP_FLAGS:
        if name in flags:
            bits |= bit
    fields = [src_port, dst_port, seq, ack, bits, window, checksum, urgent]
    widths = [2, 2, 4, 4, 2, 2, 2, 2]
    return b"".join(
        int(v).to_bytes(w, "big") for v, w in zip(fields, widths)
    ).hex()


# --------------------------------------------------------------------------
# TLS records
# --------------------------------------------------------------------------

TLS_CONTENT_TYPES = {
    20: "change_cipher_spec",
    21: "alert",
    22: "handshake",
    23: "application_data",
}

TLS_HANDSHAKE_TYPES = {
    1: "client_hello",
    2: "server_hello",
    4: "new_session_ticket",
    5: "end_of_early_data",
    8: "encrypted_extensions",
    11: "certificate",
    13: "certificate_request",
    15: "certificate_verify",
    20: "finished",
}

TLS_VERSIONS = {
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


def parse_tls_record(data):
    """Decode a single TLS record header (and handshake type when present).

    In TLS 1.3 the record ``legacy_version`` is 0x0303 and the real version
    lives in supported_versions / ServerHello extensions, so it is reported
    as "legacy" rather than pretending it is the negotiated version.
    """
    raw = hex_to_bytes(data)
    if len(raw) < 5:
        raise ValueError("a TLS record needs a 5-byte header")
    content_type, version, length = raw[0], int.from_bytes(raw[1:3], "big"), int.from_bytes(raw[3:5], "big")
    out = {
        "content_type": content_type,
        "content_type_name": TLS_CONTENT_TYPES.get(content_type, "unknown"),
        "legacy_version": version,
        "legacy_version_name": TLS_VERSIONS.get(version, "unknown"),
        "length": length,
        "header_bytes": 5,
        "body_present": len(raw) - 5,
        "encrypted": content_type == 23,
    }
    if content_type == 22 and len(raw) >= 6:
        hs = raw[5]
        out["handshake_type"] = hs
        out["handshake_type_name"] = TLS_HANDSHAKE_TYPES.get(hs, "unknown")
        if len(raw) >= 9:
            out["handshake_length"] = int.from_bytes(raw[6:9], "big")
    return out


def tls_record_hex(content_type, payload, version=0x0303, length=None):
    payload = hex_to_bytes(payload)
    if length is None:
        length = len(payload)
    return (bytes([content_type]) + version.to_bytes(2, "big")
            + length.to_bytes(2, "big") + payload).hex()


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

_HTTP_LINE = re.compile(r"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE) (\S+) (HTTP/\d(?:\.\d)?)$")
_HTTP_STATUS = re.compile(r"^(HTTP/\d(?:\.\d)?) (\d{3})(?: (.*))?$")


def parse_http_message(text):
    """Parse the head of a request or response.

    Header names are case-insensitive in HTTP, so ``header_map`` lowercases
    them while ``headers`` keeps the on-the-wire order and spelling.  Repeated
    headers are preserved in both structures (as a list in the map).
    """
    text = text.replace("\r\n", "\n")
    if "\n\n" in text:
        head, body = text.split("\n\n", 1)
    else:
        head, body = text, ""
    lines = head.split("\n")
    if not lines or not lines[0].strip():
        raise ValueError("empty HTTP message")
    start = lines[0].rstrip()
    request = _HTTP_LINE.match(start)
    status = _HTTP_STATUS.match(start)
    headers = []
    for line in lines[1:]:
        if not line:
            continue
        if ":" not in line:
            raise ValueError(f"malformed header line: {line!r}")
        name, value = line.split(":", 1)
        headers.append({"name": name.strip(), "value": value.strip()})
    header_map = {}
    for h in headers:
        header_map.setdefault(h["name"].lower(), []).append(h["value"])
    result = {
        "start_line": start,
        "headers": headers,
        "header_map": header_map,
        "body": body,
        "body_bytes": len(body.encode("utf-8")),
        "kind": "request" if request else ("response" if status else "unknown"),
    }
    if request:
        result["method"], result["target"], result["protocol"] = request.groups()
    if status:
        result["protocol"], result["status"] = status.group(1), int(status.group(2))
        result["reason"] = (status.group(3) or "").strip()
    return result


def header_first(message, name, default=None):
    values = message.get("header_map", {}).get(name.lower())
    return values[0] if values else default


# --------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def parse_openssl_date(value):
    """'Nov 24 23:48:34 2026 GMT' -> aware datetime (UTC)."""
    value = " ".join(value.split())
    m = re.match(
        r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT",
        value,
    )
    if not m:
        raise ValueError(f"unrecognised OpenSSL date: {value!r}")
    mon, day, hh, mm, ss, year = m.groups()
    return datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm),
                    int(ss), tzinfo=timezone.utc)


def format_date(dt):
    return dt.strftime("%Y-%m-%d")


def days_between(later, earlier):
    return (later - earlier).total_seconds() / 86400.0


def days_left(not_after, now):
    return days_between(not_after, now)


def normalize_dn(dn):
    """Normalise an OpenSSL distinguished name for string comparison."""
    parts = [p.strip() for p in dn.split(",") if p.strip()]
    return ",".join(parts)


def parse_san(text):
    """Return DNS names from an X509v3 SAN extension block or 'DNS:a, DNS:b'."""
    names = re.findall(r"DNS:([^,\s]+)", text)
    return [n.rstrip(".") for n in names]


def parse_cert_text(text):
    """Parse one ``openssl x509 -noout -text`` block.

    Only the fields the page actually shows are extracted.  This is not a
    general X.509 parser: extensions are read with targeted regular
    expressions and unknown extensions are ignored.
    """
    def grab(pattern, flags=re.M):
        m = re.search(pattern, text, flags)
        return m.group(1).strip() if m else None

    subject = grab(r"^\s*Subject:\s*(.+)$")
    issuer = grab(r"^\s*Issuer:\s*(.+)$")
    serial = grab(r"^\s*Serial Number:\s*\n?\s*([0-9a-f:]+)\s*$", re.M | re.I)
    sig_alg = grab(r"^\s*Signature Algorithm:\s*(\S+)\s*$")
    not_before = grab(r"Not Before:\s*(.+?GMT)")
    not_after = grab(r"Not After\s*:\s*(.+?GMT)")
    pubkey = grab(r"Public Key Algorithm:\s*(\S+)")
    curve = grab(r"ASN1 OID:\s*(\S+)") or grab(r"NIST CURVE:\s*(\S+)")
    ca = grab(r"X509v3 Basic Constraints:[^\n]*\n\s*CA:(TRUE|FALSE)")
    key_usage = grab(r"X509v3 Key Usage:[^\n]*\n\s*([A-Za-z, ]+)")
    ocsp = grab(r"OCSP - URI:(\S+)")
    crl = grab(r"URI:(https?://\S+?\.crl)")
    san_block = grab(
        r"X509v3 Subject Alternative Name:[^\n]*\n((?:\s+[^\n]+\n?)+)")
    if not san_block:
        san_block = grab(r"X509v3 Subject Alternative Name:[^\n]*\n\s*(.+)")
    sans = parse_san(san_block or "")

    missing = [k for k, v in {
        "subject": subject, "issuer": issuer,
        "not_before": not_before, "not_after": not_after,
    }.items() if not v]
    if missing:
        raise ValueError("certificate text missing: " + ", ".join(missing))

    cn = None
    m = re.search(r"(?:^|,\s*)CN=([^,]+)", subject)
    if m:
        cn = m.group(1)

    return {
        "subject": subject,
        "subject_cn": cn,
        "issuer": issuer,
        "serial": serial or "",
        "signature_algorithm": sig_alg or "",
        "not_before": not_before,
        "not_after": not_after,
        "not_before_iso": format_date(parse_openssl_date(not_before)),
        "not_after_iso": format_date(parse_openssl_date(not_after)),
        "public_key": pubkey or "",
        "curve": curve or "",
        "is_ca": (ca or "").upper() == "TRUE",
        "key_usage": " ".join((key_usage or "").split()),
        "san": sans,
        "ocsp": ocsp,
        "crl": crl,
        "self_signed": normalize_dn(subject) == normalize_dn(issuer),
    }


def parse_chain_text(text):
    """Parse a file made of ``=== path`` markers and x509 -text blocks."""
    certs = []
    chunks = re.split(r"^===\s*.*$", text, flags=re.M)
    for chunk in chunks:
        if "Subject:" not in chunk:
            continue
        certs.append(parse_cert_text(chunk))
    return certs


def hostname_matches(pattern, host):
    """RFC 6125-style match with wildcard only in the left-most label.

    ``*.example.com`` matches ``www.example.com`` but not ``example.com`` and
    not ``a.b.example.com``.  A wildcard anywhere else is treated literally
    (and therefore never matches).
    """
    pattern = pattern.strip().rstrip(".").lower()
    host = host.strip().rstrip(".").lower()
    if not pattern or not host:
        return False
    if "*" not in pattern:
        return pattern == host
    if pattern.count("*") != 1 or not pattern.startswith("*."):
        return False
    suffix = pattern[1:]  # ".example.com"
    if not host.endswith(suffix):
        return False
    left = host[: -len(suffix)]
    return bool(left) and "." not in left


def validate_chain(chain, host, now, trust_anchors):
    """Check hostname, dates, name-links and the trust anchor.

    This checks the *declared* issuer/subject linkage, not the cryptographic
    signature bytes.  The real signature check needs the issuer public key and
    is done by the browser/library; the page labels this distinction.
    """
    now = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    checks = []
    leaf = chain[0] if chain else None

    san_hit = None
    if leaf:
        for pattern in leaf.get("san", []):
            if hostname_matches(pattern, host):
                san_hit = pattern
                break
    checks.append({
        "id": "hostname",
        "ok": san_hit is not None,
        "detail": f"{host} 命中 SAN {san_hit}" if san_hit else f"{host} 不在 SAN 中",
    })

    expired = []
    for i, cert in enumerate(chain):
        start = parse_openssl_date(cert["not_before"])
        end = parse_openssl_date(cert["not_after"])
        if not (start <= now <= end):
            expired.append(i)
    checks.append({
        "id": "validity",
        "ok": not expired,
        "detail": "所有证书在有效期内" if not expired else f"第 {', '.join(map(str, expired))} 张不在有效期内",
    })

    links = []
    for i in range(len(chain) - 1):
        links.append(normalize_dn(chain[i]["issuer"]) == normalize_dn(chain[i + 1]["subject"]))
    checks.append({
        "id": "chain",
        "ok": all(links) and len(chain) > 1,
        "detail": "每张证书的 Issuer 等于上一张的 Subject" if all(links) and len(chain) > 1
                  else "证书链在某一环断开：Issuer 与上一张 Subject 不一致",
        "links": links,
    })

    trusted = False
    anchor = None
    if chain:
        root = chain[-1]
        anchors = {normalize_dn(a) for a in trust_anchors}
        if root["self_signed"] and normalize_dn(root["subject"]) in anchors:
            trusted, anchor = True, root["subject_cn"]
        elif normalize_dn(root["issuer"]) in anchors:
            trusted, anchor = True, root["issuer"]
    checks.append({
        "id": "trust",
        "ok": trusted,
        "detail": f"信任锚：{anchor}" if trusted else "链末端没有落到本地信任库",
    })
    return {"ok": all(c["ok"] for c in checks), "checks": checks}


# --------------------------------------------------------------------------
# Misc
# --------------------------------------------------------------------------

def human_bytes(n):
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def parse_hexdump(text):
    """Parse ``xxd -g1``-like output into bytes (used for fixtures)."""
    out = bytearray()
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        m = re.match(r"^[0-9a-fA-F]{4,8}:\s+(.*)$", line)
        if not m:
            continue
        for token in m.group(1).split():
            if re.fullmatch(r"[0-9a-fA-F]{2}", token):
                out.append(int(token, 16))
    return bytes(out)
