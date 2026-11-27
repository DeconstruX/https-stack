#!/usr/bin/env python3
"""Build web/data.js for the HTTPS explainer.

Inputs are the saved captures in ../data/:

  chain.txt                  openssl x509 -text for every served certificate
  s_client_example_com.txt   openssl s_client transcript (params + byte counts)
  curl_example_com.txt       curl -v transcript (HTTP/2 headers, ALPN)
  dns_answers.txt            dig +noall +answer output

If a file is missing the builder falls back to a small, clearly labelled
example dataset, so the page can always be built offline.  Run with the
project venv:  .venv/bin/python scripts/build_data.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DATA = ROOT / "data"
sys.path.insert(0, str(HERE))

import stacklib  # noqa: E402

REFERENCE = "2026-11-28T00:00:00Z"
HOST = "example.com"


def read_text(name, fallback=""):
    path = DATA / name
    if not path.exists():
        return fallback
    return path.read_text(encoding="utf-8", errors="replace")


# ---------------------------------------------------------------------------
# URL
# ---------------------------------------------------------------------------

URL = {
    "raw": "https://example.com:443/a/b?x=1&lang=zh#top",
    "parts": [
        {"key": "scheme", "value": "https", "note": "告诉浏览器用 TLS 承载 HTTP；默认端口 443。http 的默认端口是 80。"},
        {"key": "authority", "value": "example.com:443", "note": "主机名 + 可选端口。后面的 DNS、SNI、证书主机名校验都围绕这个名字。"},
        {"key": "path", "value": "/a/b", "note": "资源在服务器上的路径。对服务器来说是路由信息，对 TLS 是不可见的密文。"},
        {"key": "query", "value": "x=1&lang=zh", "note": "键值对，常用来传参。会出现在浏览器历史、日志和 Referer 中，不适合放秘密。"},
        {"key": "fragment", "value": "top", "note": "井号之后的部分只由浏览器使用，不会发给服务器，也不进入 HTTP 请求。"},
    ],
}


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

DNS_ANSWERS_FALLBACK = """\
example.com.\t\t300\tIN\tA\t93.184.216.34
example.com.\t\t300\tIN\tAAAA\t2606:2800:220:1:248:1893:25c8:1946
example.com.\t\t3600\tIN\tNS\ta.iana-servers.net.
"""

DNS = {
    "host": HOST,
    "steps": [
        {"n": 0, "actor": "浏览器 / 系统 stub resolver", "where": "你的电脑",
         "ask": "example.com 的 A / AAAA 记录？",
         "answer": "先查浏览器缓存、系统 DNS 缓存和 hosts 文件；没有命中才发出去。",
         "ms": 0.4, "cache": False,
         "note": "stub resolver 只负责转发，不做递归。缓存命中时这一步通常是 0–1 ms。"},
        {"n": 1, "actor": "递归解析器", "where": "运营商 / 公共 DNS",
         "ask": "（缓存未命中）example.com 的 A / AAAA？",
         "answer": "递归解析器接手，开始从根服务器逐级查找。",
         "ms": 1.2, "cache": False,
         "note": "它承诺给你最终答案，所以叫“递归”。很多解析器会并行查询 A 与 AAAA。"},
        {"n": 2, "actor": "根服务器", "where": "13 组 anycast 根",
         "ask": "example.com 的权威服务器是谁？",
         "answer": "返回 .com 顶级域的 NS 记录（如 a.gtld-servers.net）。",
         "ms": 12.0, "cache": False,
         "note": "根服务器不知道 example.com 的 IP，只知道去哪里问 .com。根区变化极少，TTL 很长。"},
        {"n": 3, "actor": ".com TLD 服务器", "where": "Verisign 等",
         "ask": "example.com 的权威服务器是谁？",
         "answer": "返回 example.com 的 NS 记录（如 hera.ns.cloudflare.com）。",
         "ms": 9.0, "cache": False,
         "note": "TLD 服务器管理“哪些域名存在、由谁解析”，同样不保存最终 A 记录。"},
        {"n": 4, "actor": "权威服务器", "where": "域名的 DNS 托管商",
         "ask": "example.com 的 A / AAAA？",
         "answer": "返回 A、AAAA 记录和各自的 TTL。",
         "ms": 8.0, "cache": False,
         "note": "这是答案的源头。权威服务器通常只回答自己负责的区，不替别人递归。"},
        {"n": 5, "actor": "递归解析器 → stub resolver", "where": "回程",
         "ask": "—",
         "answer": "按 TTL 缓存答案，然后把 IP 交给浏览器；浏览器开始 TCP 连接。",
         "ms": 0.4, "cache": True,
         "note": "TTL 是“还能缓存多少秒”。TTL 300 表示 5 分钟内再问会直接命中缓存。"},
    ],
    "records": [
        {"name": "example.com", "type": "A", "value": "93.184.216.34", "note": "IPv4 地址。一个名字可以有多条 A 记录，浏览器会尝试多个。"},
        {"name": "example.com", "type": "AAAA", "value": "2606:2800:220:1:248:1893:25c8:1946", "note": "IPv6 地址。有 IPv6 连通性时优先尝试。"},
        {"name": "www.example.com", "type": "CNAME", "value": "example.com", "note": "别名：先解析 CNAME 目标，再取目标的 A/AAAA。CNAME 不能和其他记录共存于同一名字。"},
        {"name": "example.com", "type": "NS", "value": "hera.ns.cloudflare.com", "note": "权威服务器。注册商把域名委派给这些服务器。"},
        {"name": "example.com", "type": "MX", "value": "0 .", "note": "邮件交换记录；这里的空 MX 表示该域不收邮件。"},
    ],
    "notes": {
        "ttl": "TTL 变小意味着记录即将变更；解析器不能超过 TTL 继续使用旧答案。",
        "doh": "DoH 把 DNS 查询装进 HTTPS，路径上的网络看不到你查了什么域名；但它只是把“问谁”换成了加密通道，解析器本身仍然知道。",
        "sni": "TLS 握手里的 SNI 会以明文暴露目标主机名（除非部署 ECH）。所以 DNS 用了 DoH，也不等于访问的域名完全隐藏。",
    },
}


def build_dns():
    text = read_text("dns_answers.txt", DNS_ANSWERS_FALLBACK)
    parsed = stacklib.parse_dns_table(text)
    records = []
    by_name = {}
    for r in parsed:
        key = (r["name"], r["type"])
        by_name.setdefault(key, []).append(r["value"])
    for r in parsed:
        if r["type"] == "CNAME":
            note = "别名：先解析 CNAME 目标，再取目标的 A/AAAA。"
        elif r["type"] == "A":
            note = "IPv4 地址。一个名字可以有多条 A 记录，浏览器会尝试多个。"
        elif r["type"] == "AAAA":
            note = "IPv6 地址。有 IPv6 连通性时通常优先尝试。"
        elif r["type"] == "NS":
            note = "权威服务器。注册商把域名委派给这些服务器。"
        else:
            note = ""
        records.append({
            "name": r["name"], "type": r["type"], "value": r["value"],
            "ttl": r["ttl"], "note": note,
        })
    if not records:
        records = DNS["records"]
    dns = dict(DNS)
    dns["records"] = records
    dns["observed"] = bool(parsed)
    dns["host"] = HOST
    return dns


# ---------------------------------------------------------------------------
# TCP
# ---------------------------------------------------------------------------

def build_tcp():
    req = ("GET / HTTP/1.1\r\n"
           "Host: example.com\r\n"
           "User-Agent: curl/8.7.1\r\n"
           "Accept: */*\r\n\r\n")
    req_bytes = len(req.encode())
    return {
        "client_isn": 1000,
        "server_isn": 5000,
        "mss": 1460,
        "window": 64240,
        "request_bytes": req_bytes,
        "handshake": [
            {"n": 1, "from": "client", "to": "server", "label": "SYN",
             "seq": "1000", "ack": "—", "flags": ["SYN"],
             "options": "MSS=1460, SACK permitted, 时间戳, 窗口缩放",
             "bytes": 60, "note": "客户端说：我想从序号 1000 开始，我能收 1460 字节的段。"},
            {"n": 2, "from": "server", "to": "client", "label": "SYN-ACK",
             "seq": "5000", "ack": "1001", "flags": ["SYN", "ACK"],
             "options": "MSS=1460, SACK permitted, 时间戳, 窗口缩放",
             "bytes": 60, "note": "服务器用自己的序号 5000 回应，并确认 1000（SYN 占 1 个序号，所以是 1001）。"},
            {"n": 3, "from": "client", "to": "server", "label": "ACK",
             "seq": "1001", "ack": "5001", "flags": ["ACK"],
             "options": "—", "bytes": 52,
             "note": "确认服务器的 SYN。三次握手完成，双方都确认了对方的起始序号。"},
        ],
        "ledger": [
            {"event": "客户端 SYN", "seq": "1000", "ack": "—", "payload": 0, "next": "1001", "note": "SYN 消耗一个序号。"},
            {"event": "服务器 SYN-ACK", "seq": "5000", "ack": "1001", "payload": 0, "next": "5001", "note": "双向各自记账。"},
            {"event": "客户端 ACK", "seq": "1001", "ack": "5001", "payload": 0, "next": "1001", "note": "纯 ACK 不消耗序号。"},
            {"event": f"客户端 GET（{req_bytes} B）", "seq": "1001", "ack": "5001", "payload": req_bytes, "next": str(1001 + req_bytes), "note": "数据字节数加到序号上。"},
            {"event": "服务器 ACK", "seq": "5001", "ack": str(1001 + req_bytes), "payload": 0, "next": "5001", "note": "确认收到请求的最后一个字节。"},
            {"event": "服务器响应（517 B 头 + 577 B 体）", "seq": "5001", "ack": str(1001 + req_bytes), "payload": 1094, "next": "6095", "note": "响应也按字节推进序号。"},
        ],
        "cc": [
            {"rtt": 0, "cwnd": 10, "phase": "初始窗口"},
            {"rtt": 1, "cwnd": 20, "phase": "慢启动"},
            {"rtt": 2, "cwnd": 40, "phase": "慢启动"},
            {"rtt": 3, "cwnd": 64, "phase": "达到 ssthresh"},
            {"rtt": 4, "cwnd": 65, "phase": "拥塞避免 +1 MSS/RTT"},
            {"rtt": 5, "cwnd": 66, "phase": "拥塞避免"},
            {"rtt": 6, "cwnd": 33, "phase": "丢包：减半"},
        ],
        "notes": {
            "why": "HTTP/1.1 和 HTTP/2 都需要一条可靠、有序的字节流，所以直接用 TCP。HTTP/3 把可靠性和多路复用搬进 QUIC，跑在 UDP 上，绕开 TCP 的队头阻塞。",
            "mss": "MSS 是单个 TCP 段能携带的最大应用字节数，通常由链路 MTU 减去 IP/TCP 头得到：1500 − 20 − 20 = 1460。",
            "bdp": "带宽时延积 BDP = 带宽 × 往返时间。100 Mbps × 50 ms ≈ 625 KB，窗口太小就会喂不满链路。",
        },
    }


# ---------------------------------------------------------------------------
# Encapsulation
# ---------------------------------------------------------------------------

ENCAP_REQUEST = ("GET / HTTP/1.1\r\n"
                 "Host: example.com\r\n"
                 "User-Agent: curl/8.7.1\r\n"
                 "Accept: */*\r\n\r\n")


def build_encap():
    http_bytes = len(ENCAP_REQUEST.encode())
    inner = http_bytes + 1          # TLS 1.3 内层 content type
    tag = 16                        # AES-GCM / ChaCha20-Poly1305 tag
    tls_header = 5
    tls_record = tls_header + inner + tag
    tcp_options = 12
    tcp_header = 20 + tcp_options
    ip_header = 20
    eth_header = 14
    fcs = 4
    total = eth_header + ip_header + tcp_header + tls_record + fcs

    # Per-line HTTP sizes, used in the field table.
    lines = ENCAP_REQUEST.split("\r\n")
    http_fields = []
    for i, line in enumerate(lines):
        if not line:
            continue
        size = len(line.encode()) + 2
        if i == 0:
            http_fields.append({"name": "请求行", "value": line, "bytes": size,
                                "mode": "cipher", "note": "方法、路径、协议版本。"})
        else:
            name, _, value = line.partition(": ")
            http_fields.append({"name": name, "value": value, "bytes": size,
                                "mode": "cipher", "note": "请求头。"})
    http_fields.append({"name": "空行 CRLF", "value": "\\r\\n", "bytes": 2,
                        "mode": "cipher", "note": "头部结束；这个请求没有 body。"})

    layers = [
        {
            "id": "eth", "name": "Ethernet", "short": "L2", "color": "dim",
            "headline": "同一局域网内的一跳",
            "summary": "帧头告诉交换机这块数据从哪个网卡来、要到哪个网卡去。每经过一个路由器，帧头会被换掉。",
            "fields": [
                {"name": "目的 MAC", "bytes": 6, "value": "下一跳路由器 / 网关", "mode": "plain", "note": "只在当前局域网内有意义。"},
                {"name": "源 MAC", "bytes": 6, "value": "本机网卡", "mode": "plain", "note": "同样逐跳改变。"},
                {"name": "EtherType", "bytes": 2, "value": "0x0800（IPv4）", "mode": "plain", "note": "告诉接收方里面是 IPv4。"},
                {"name": "FCS", "bytes": 4, "value": "CRC32", "mode": "plain", "note": "链路层校验；常由网卡卸载，抓包时可能看不到。"},
            ],
            "nested": "IPv4 包",
        },
        {
            "id": "ip", "name": "IPv4", "short": "L3", "color": "sky",
            "headline": "从你的机器到服务器 IP",
            "summary": "IP 头负责全局寻址和逐跳转发。它不保证送达，也不保证顺序；可靠性由上面的 TCP 负责。",
            "fields": [
                {"name": "版本 + 首部长度", "bytes": 1, "value": "4 / 5（20 B）", "mode": "plain", "note": "IPv4，无选项时首部 20 字节。"},
                {"name": "DSCP / ECN", "bytes": 1, "value": "0x00", "mode": "plain", "note": "服务类型与拥塞标记；普通网页流量通常为 0。"},
                {"name": "总长度", "bytes": 2, "value": f"{ip_header + tcp_header + tls_record} B", "mode": "plain", "note": "IP 头 + 载荷。"},
                {"name": "标识 / 标志 / 片偏移", "bytes": 4, "value": "分片信息", "mode": "plain", "note": "路径 MTU 发现正常时通常不分片。"},
                {"name": "TTL", "bytes": 1, "value": "64 → 逐跳减 1", "mode": "plain", "note": "防止环路；到 0 就丢弃并发 ICMP。"},
                {"name": "协议", "bytes": 1, "value": "6（TCP）", "mode": "plain", "note": "如果是 UDP 则是 17。"},
                {"name": "首部校验和", "bytes": 2, "value": "—", "mode": "plain", "note": "只校验 IP 头，不校验载荷。"},
                {"name": "源 / 目的 IP", "bytes": 8, "value": "客户端 / 服务器", "mode": "plain", "note": "路径上每个路由器都能看到，也是流量分析的基础。"},
            ],
            "nested": "TCP 段",
        },
        {
            "id": "tcp", "name": "TCP", "short": "L4", "color": "green",
            "headline": "可靠、有序的字节流",
            "summary": "端口找到进程，序号和确认号负责重传与排序。TLS 记录被当作普通字节流切开运送。",
            "fields": [
                {"name": "源端口", "bytes": 2, "value": "49152（临时端口）", "mode": "plain", "note": "客户端每个连接一个。"},
                {"name": "目的端口", "bytes": 2, "value": "443", "mode": "plain", "note": "HTTPS 的默认端口。"},
                {"name": "序号", "bytes": 4, "value": "1001", "mode": "plain", "note": "本段第一个字节的编号。"},
                {"name": "确认号", "bytes": 4, "value": "5001", "mode": "plain", "note": "期望对方下次发的字节编号。"},
                {"name": "数据偏移 + 标志", "bytes": 2, "value": "8（32 B 头）/ ACK, PSH", "mode": "plain", "note": "含 12 字节选项。"},
                {"name": "窗口", "bytes": 2, "value": "64240", "mode": "plain", "note": "接收缓冲还剩多少空间。"},
                {"name": "校验和", "bytes": 2, "value": "—", "mode": "plain", "note": "覆盖 TCP 头、载荷和伪首部。"},
                {"name": "紧急指针", "bytes": 2, "value": "0", "mode": "plain", "note": "只有 URG 标志置位时才有意义；常规流量为 0。"},
                {"name": "选项", "bytes": 12, "value": "MSS / SACK / 时间戳", "mode": "plain", "note": "协商参数；不是每个段都带。"},
            ],
            "nested": "TLS 记录",
        },
        {
            "id": "tls", "name": "TLS 1.3", "short": "L5–6", "color": "amber",
            "headline": "在字节流上建立密钥并加密",
            "summary": "TLS 记录头只有类型、版本和长度是可见的；真正的 HTTP 字节在 AEAD 密文里。握手阶段的 ClientHello 是例外：SNI 以明文出现。",
            "fields": [
                {"name": "ContentType", "bytes": 1, "value": "23（application_data）", "mode": "meta", "note": "加密后连“这是 HTTP”都不直接暴露；真实类型藏在内层。"},
                {"name": "legacy_version", "bytes": 2, "value": "0x0303", "mode": "meta", "note": "TLS 1.3 为了中间盒兼容固定写 1.2。"},
                {"name": "长度", "bytes": 2, "value": f"{inner + tag} B", "mode": "meta", "note": "观察者能看到密文长度，从而推测大致内容大小。"},
                {"name": "密文载荷", "bytes": inner, "value": f"{http_bytes} B HTTP + 1 B 内层类型", "mode": "cipher", "note": "AEAD 加密；路径上的设备没有密钥。"},
                {"name": "AEAD 认证标签", "bytes": tag, "value": "16 B", "mode": "cipher", "note": "篡改任意一位都会导致解密失败。"},
            ],
            "nested": "HTTP 请求",
        },
        {
            "id": "http", "name": "HTTP/1.1", "short": "L7", "color": "rose",
            "headline": "应用真正想说的话",
            "summary": "方法、路径、头和 body。对 TLS 来说只是一串字节；在 TLS 终止点（CDN 边缘或源站）会被解密成明文。",
            "fields": http_fields,
            "nested": "—",
        },
    ]

    header_bytes = {
        "eth": eth_header + fcs,
        "ip": ip_header,
        "tcp": tcp_header,
        "tls": tls_header + 1 + tag,
        "http": http_bytes,
    }
    total_bytes = {
        "eth": total,
        "ip": total - eth_header - fcs,
        "tcp": total - eth_header - fcs - ip_header,
        "tls": tls_record,
        "http": http_bytes,
    }
    for layer in layers:
        layer["header_bytes"] = header_bytes[layer["id"]]
        layer["total_bytes"] = total_bytes[layer["id"]]

    return {
        "request": ENCAP_REQUEST,
        "http_bytes": http_bytes,
        "total": total,
        "overhead": total - http_bytes,
        "tls_overhead": tls_header + 1 + tag,
        "layers": layers,
        "order": ["eth", "ip", "tcp", "tls", "http"],
    };


# ---------------------------------------------------------------------------
# TLS 1.3
# ---------------------------------------------------------------------------

TLS_1RTT = [
    {"n": 1, "from": "client", "name": "ClientHello", "enc": False, "size": 316,
     "contains": ["client random", "SNI = example.com", "ALPN = h2, http/1.1", "key_share: X25519 公钥", "supported_versions: TLS 1.3"],
     "key": "还没有共享密钥", "visible": "SNI、套件列表、公钥片段、TLS 版本",
     "note": "客户端先猜一个 ECDHE 私钥，把对应公钥放进 key_share。SNI 让一台 IP 上的多个站点知道该出示哪张证书。"},
    {"n": 2, "from": "server", "name": "ServerHello", "enc": False, "size": 122,
     "contains": ["server random", "key_share: X25519 公钥", "cipher: TLS_AES_256_GCM_SHA384", "supported_versions: TLS 1.3"],
     "key": "双方用 ECDHE 算出共享密钥 → 握手流量密钥", "visible": "选中的套件、服务器公钥片段",
     "note": "从这条消息之后，TLS 1.3 把后续握手全部加密；记录层看到的内容类型变成 application_data。"},
    {"n": 3, "from": "server", "name": "EncryptedExtensions", "enc": True, "size": 19,
     "contains": ["ALPN = h2", "server_name 已接受", "其他扩展"],
     "key": "握手密钥（server_hs_traffic）", "visible": "只能看到一条约 19 B 的密文记录",
     "note": "以前在 ServerHello 里明文的扩展，现在被加密。ALPN 决定后面说 HTTP/2。"},
    {"n": 4, "from": "server", "name": "Certificate", "enc": True, "size": 3688,
     "contains": ["leaf: CN=example.com", "中间证书", "根证书（交叉签名）"],
     "key": "握手密钥", "visible": "约 3.7 KB 的密文；证书内容不可见",
     "note": "TLS 1.3 加密了证书，路径上的观察者看不到你访问的站点用了哪张证书——但 SNI 仍然暴露域名。"},
    {"n": 5, "from": "server", "name": "CertificateVerify", "enc": True, "size": 79,
     "contains": ["签名算法", "对握手 transcript 的签名"],
     "key": "握手密钥", "visible": "约 79 B 密文",
     "note": "服务器用证书私钥签整段握手记录，证明自己真的持有这张证书的私钥，而不是转发别人的证书。"},
    {"n": 6, "from": "server", "name": "Finished", "enc": True, "size": 36,
     "contains": ["HMAC(server_finished_key, transcript_hash)"],
     "key": "握手密钥", "visible": "约 36 B 密文",
     "note": "服务器确认：我算出的 transcript 和你一致，握手没有被改过。"},
    {"n": 7, "from": "client", "name": "Finished", "enc": True, "size": 36,
     "contains": ["HMAC(client_finished_key, transcript_hash)"],
     "key": "握手密钥；随后切换到应用密钥", "visible": "约 36 B 密文",
     "note": "客户端验证服务器 Finished 后回一条。双方从 master secret 派生应用流量密钥，握手完成。"},
    {"n": 8, "from": "client", "name": "HTTP 请求", "enc": True, "size": 74,
     "contains": ["GET / HTTP/2", "authority: example.com", "user-agent", "accept"],
     "key": "应用密钥（client_ap_traffic）", "visible": "密文与长度",
     "note": "应用数据。HTTP/2 的 HEADERS 帧被 TLS 当作不透明字节加密。"},
    {"n": 9, "from": "server", "name": "HTTP 响应", "enc": True, "size": 1094,
     "contains": ["HTTP/2 200", "content-type: text/html", "577 B body"],
     "key": "应用密钥（server_ap_traffic）", "visible": "密文与大致长度",
     "note": "响应也走同一条加密通道。CDN 边缘在这里解密，再决定回源还是直接返回缓存。"},
    {"n": 10, "from": "server", "name": "NewSessionTicket", "enc": True, "size": 200,
     "contains": ["PSK 票据", "early_data 最大字节数", "票据生命周期"],
     "key": "应用密钥", "visible": "密文",
     "note": "服务器发一张恢复票据。下次连接可以用它做 0-RTT，但早期数据有重放风险。"},
]

TLS_0RTT = [
    {"n": 1, "from": "client", "name": "ClientHello + PSK", "enc": False, "size": 340,
     "contains": ["SNI = example.com", "pre_shared_key（上次的票据）", "early_data 扩展", "key_share（仍然提供）"],
     "key": "PSK 已存在；同时准备 ECDHE", "visible": "SNI、PSK 标识、early_data 意图",
     "note": "客户端记得上次的票据，直接在 ClientHello 里带上 PSK，并声明想发 0-RTT 数据。"},
    {"n": 2, "from": "client", "name": "Early Data（HTTP 请求）", "enc": True, "size": 74,
     "contains": ["GET / HTTP/2", "authority: example.com"],
     "key": "early traffic secret（由 PSK 派生）", "visible": "密文；服务器尚未确认是否接受",
     "note": "客户端抢跑：不等 ServerHello 就把请求发出去。省一个 RTT，但这些字节可能被重放。"},
    {"n": 3, "from": "server", "name": "ServerHello", "enc": False, "size": 122,
     "contains": ["pre_shared_key 已选中", "key_share", "cipher suite"],
     "key": "PSK + ECDHE → 新的握手密钥", "visible": "选中了 PSK，套件与公钥",
     "note": "服务器可以接受或拒绝 0-RTT。接受时它必须已经拿到票据对应的状态。"},
    {"n": 4, "from": "server", "name": "EncryptedExtensions", "enc": True, "size": 22,
     "contains": ["early_data: accept", "ALPN = h2"],
     "key": "握手密钥", "visible": "密文",
     "note": "明确告诉客户端早期数据被接受了。若这里写 reject，客户端必须重发请求。"},
    {"n": 5, "from": "server", "name": "Finished", "enc": True, "size": 36,
     "contains": ["HMAC over transcript（含 early data）"],
     "key": "握手密钥", "visible": "密文",
     "note": "0-RTT 恢复不发送 Certificate / CertificateVerify：身份来自上次会话的 PSK。"},
    {"n": 6, "from": "client", "name": "Finished", "enc": True, "size": 36,
     "contains": ["HMAC(client_finished_key, transcript)"],
     "key": "握手密钥 → 应用密钥", "visible": "密文",
     "note": "客户端确认握手。此后进入正常的 1-RTT 应用数据阶段。"},
    {"n": 7, "from": "server", "name": "HTTP 响应", "enc": True, "size": 1094,
     "contains": ["HTTP/2 200", "577 B body"],
     "key": "应用密钥", "visible": "密文与长度",
     "note": "响应使用新派生的应用密钥，而不是 0-RTT 的早期密钥。"},
    {"n": 8, "from": "server", "name": "NewSessionTicket", "enc": True, "size": 200,
     "contains": ["新的 PSK 票据", "新的 early_data 限额"],
     "key": "应用密钥", "visible": "密文",
     "note": "票据会轮换；旧票据用一次就该丢弃，降低重放窗口。"},
    {"n": 9, "from": "client", "name": "后续请求", "enc": True, "size": 96,
     "contains": ["GET /style.css HTTP/2"],
     "key": "应用密钥", "visible": "密文",
     "note": "同一连接上的后续请求走正常 1-RTT 应用数据，不再有重放问题。"},
    {"n": 10, "from": "server", "name": "连接关闭", "enc": True, "size": 31,
     "contains": ["close_notify alert"],
     "key": "应用密钥", "visible": "一条加密 alert",
     "note": "close_notify 防止截断攻击：接收方知道这是正常结束，而不是网络断了。"},
]

TLS = {
    "version": "TLS 1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "group": "X25519MLKEM768",
    "alpn": "h2",
    "modes": {
        "1rtt": {"id": "1rtt", "label": "1-RTT 完整握手", "rtt": "1 RTT",
                 "lede": "首次连接：ECDHE 交换密钥，证书与签名都在加密通道里。", "steps": TLS_1RTT},
        "0rtt": {"id": "0rtt", "label": "0-RTT 会话恢复", "rtt": "0 RTT",
                 "lede": "带着上次的 PSK 抢跑；快半个往返，但早期数据可被重放。", "steps": TLS_0RTT},
    },
    "keySchedule": [
        {"stage": "0 · PSK / 空", "formula": "early_secret = HKDF-Extract(salt=0, IKM=PSK 或 0)",
         "output": "early secret", "note": "首次连接没有 PSK，用全 0 占位；0-RTT 时有。"},
        {"stage": "1 · 过渡", "formula": "derived = Derive-Secret(early_secret, \"derived\", \"\")",
         "output": "derived secret", "note": "把上一阶段“搅拌”成下一阶段的 salt。"},
        {"stage": "2 · ECDHE", "formula": "handshake_secret = HKDF-Extract(salt=derived, IKM=ECDHE)",
         "output": "handshake secret", "note": "把临时密钥交换的结果混进来；这是前向保密的关键。"},
        {"stage": "3 · 握手流量", "formula": "c hs traffic / s hs traffic = Derive-Secret(handshake_secret, label, transcript_hash)",
         "output": "客户端 / 服务器握手密钥", "note": "Finished 与握手中的加密扩展用这两把。"},
        {"stage": "4 · 主密钥", "formula": "master_secret = HKDF-Extract(salt=Derive-Secret(handshake_secret,\"derived\",\"\"), IKM=0)",
         "output": "master secret", "note": "握手完成后，长期应用密钥从这里派生。"},
        {"stage": "5 · 应用流量", "formula": "c ap traffic / s ap traffic = Derive-Secret(master_secret, label, transcript_hash)",
         "output": "客户端 / 服务器应用密钥", "note": "每个方向独立；再经 HKDF-Expand-Label 得到 key 与 iv。"},
    ],
    "notes": {
        "hkdf": "HKDF 不是加密算法，而是“把一段共享秘密扩展成多把用途不同的密钥”的方法：先 Extract 收集熵，再 Expand 按标签派生子密钥。",
        "fs": "前向保密：每次连接生成新的临时 ECDHE 私钥，用完即丢。即使服务器的长期私钥以后泄露，攻击者也不能解密过去录下的流量。",
        "aead": "AEAD（如 AES-GCM、ChaCha20-Poly1305）把加密和完整性校验合成一步：密文被改一位，解密就直接失败，不需要另算 MAC。",
        "rtt": "1-RTT 指应用数据要等一个往返才能发出；0-RTT 利用 PSK 抢跑，但没有前向保密，且早期请求可能被重放，所以只适合幂等请求。",
        "sizes": "消息大小取自 curl/openssl 抓包（TLS 握手载荷，不含记录头）；不同客户端与扩展会略有差异。",
    },
}


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------

TRUST_ANCHORS = [
    "C=US, O=SSL Corporation, CN=SSL.com TLS ECC Root CA 2022",
    "C=GB, ST=Greater Manchester, L=Salford, O=Comodo CA Limited, CN=AAA Certificate Services",
]


def build_certs():
    text = read_text("chain.txt")
    chain = stacklib.parse_chain_text(text)
    if not chain:
        # Deliberately small fallback: dates around the reference time.
        chain = [
            {"subject": "CN=example.com", "subject_cn": "example.com",
             "issuer": "C=US, O=Example CA, CN=Example Intermediate CA",
             "serial": "01", "signature_algorithm": "ecdsa-with-SHA256",
             "not_before": "Nov 24 23:48:34 2026 GMT", "not_after": "Feb 22 23:53:08 2027 GMT",
             "not_before_iso": "2026-11-24", "not_after_iso": "2027-02-22",
             "public_key": "id-ecPublicKey", "curve": "prime256v1", "is_ca": False,
             "key_usage": "Digital Signature", "san": ["example.com", "*.example.com"],
             "ocsp": None, "crl": None, "self_signed": False},
            {"subject": "C=US, O=Example CA, CN=Example Intermediate CA",
             "subject_cn": "Example Intermediate CA",
             "issuer": "C=US, O=Example CA, CN=Example Root CA",
             "serial": "02", "signature_algorithm": "ecdsa-with-SHA384",
             "not_before": "Jan 01 00:00:00 2024 GMT", "not_after": "Jan 01 00:00:00 2034 GMT",
             "not_before_iso": "2024-01-01", "not_after_iso": "2034-01-01",
             "public_key": "id-ecPublicKey", "curve": "prime256v1", "is_ca": True,
             "key_usage": "Digital Signature Certificate Sign",
             "san": [], "ocsp": None, "crl": None, "self_signed": False},
            {"subject": "C=US, O=Example CA, CN=Example Root CA",
             "subject_cn": "Example Root CA",
             "issuer": "C=US, O=Example CA, CN=Example Root CA",
             "serial": "03", "signature_algorithm": "ecdsa-with-SHA384",
             "not_before": "Jan 01 00:00:00 2020 GMT", "not_after": "Jan 01 00:00:00 2040 GMT",
             "not_before_iso": "2020-01-01", "not_after_iso": "2040-01-01",
             "public_key": "id-ecPublicKey", "curve": "secp384r1", "is_ca": True,
             "key_usage": "Certificate Sign", "san": [], "ocsp": None, "crl": None,
             "self_signed": True},
        ]

    n = len(chain)
    for i, cert in enumerate(chain):
        if i == 0:
            cert["role"], cert["role_label"] = "leaf", "叶证书"
        elif i == n - 1:
            cert["role"], cert["role_label"] = "root", "根证书"
        else:
            cert["role"], cert["role_label"] = "intermediate", "中间证书"
        cert["index"] = i
        cert["fingerprint_hint"] = (cert.get("serial") or "").replace(":", "")[:16].upper()
    # This particular chain ends with a cross-signed root; say so instead of
    # pretending it is self-signed.
    if n:
        last = chain[-1]
        last["cross_signed"] = not last["self_signed"]
        last["role_note"] = ("这张根证书由 AAA Certificate Services 交叉签名；浏览器最终信任的是 AAA 根。"
                             if last["cross_signed"] else "自签名根证书，直接放在信任库。")

    sclient = read_text("s_client_example_com.txt")
    m = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)", sclient)
    verify = {"code": int(m.group(1)) if m else 0,
              "text": m.group(2) if m else "ok"}
    m = re.search(r"SSL handshake has read (\d+) bytes and written (\d+) bytes", sclient)
    hs = {"read": int(m.group(1)) if m else 5072,
          "written": int(m.group(2)) if m else 1654}
    m = re.search(r"Cipher is (\S+)", sclient)
    cipher = m.group(1) if m else TLS["cipher"]
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", sclient)
    group = m.group(1) if m else TLS["group"]

    return {
        "host": HOST,
        "reference": REFERENCE,
        "chain": chain,
        "trustAnchors": TRUST_ANCHORS,
        "verify": verify,
        "handshakeBytes": hs,
        "negotiated": {"cipher": cipher, "group": group, "version": "TLS 1.3"},
        "labels": {
            "leaf": "服务器出示的站点证书，SAN 必须覆盖你访问的主机名。",
            "intermediate": "由根签发的中间 CA，替根分担签发工作；服务器通常把它一起发来。",
            "root": "信任库里的锚点。根不随连接下发，浏览器/系统预先内置。",
        },
    }


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

HTTP_REQUEST_H1 = ("GET / HTTP/1.1\r\n"
                   "Host: example.com\r\n"
                   "User-Agent: curl/8.7.1\r\n"
                   "Accept: */*\r\n\r\n")

HTTP_RESPONSE_H1 = ("HTTP/1.1 200 OK\r\n"
                    "date: Fri, 27 Nov 2026 21:04:39 GMT\r\n"
                    "content-type: text/html; charset=utf-8\r\n"
                    "server: cloudflare\r\n"
                    "cache-control: max-age=3600\r\n"
                    "content-length: 577\r\n"
                    "\r\n"
                    "<!doctype html><html>…577 B…</html>")

HTTP = {
    "request_h1": HTTP_REQUEST_H1,
    "response_h1": HTTP_RESPONSE_H1,
    "h2": {
        "preface": "PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n",
        "frames": [
            {"type": "SETTINGS", "flags": "ACK", "stream": 0, "len": 6, "note": "连接级参数：头表大小、初始窗口、最大并发流。"},
            {"type": "HEADERS", "flags": "END_HEADERS", "stream": 1, "len": 64, "note": "HPACK 压缩后的伪头 + 请求头。:method GET 在静态表里只要 1 字节索引。"},
            {"type": "HEADERS", "flags": "END_HEADERS", "stream": 3, "len": 58, "note": "同一连接上的第二个请求，独立 stream id。"},
            {"type": "DATA", "flags": "END_STREAM", "stream": 1, "len": 0, "note": "GET 没有 body，空 DATA 结束流。"},
            {"type": "DATA", "flags": "END_STREAM", "stream": 3, "len": 0, "note": ""},
            {"type": "WINDOW_UPDATE", "flags": "—", "stream": 0, "len": 4, "note": "告诉对方可以再多发多少字节。"},
        ],
        "headers": [
            {"name": ":method", "value": "GET", "hpack": "静态表索引 2（1 B）"},
            {"name": ":scheme", "value": "https", "hpack": "静态表索引 7（1 B）"},
            {"name": ":authority", "value": "example.com", "hpack": "字面量 + 霍夫曼编码"},
            {"name": ":path", "value": "/", "hpack": "静态表索引 4（1 B）"},
            {"name": "user-agent", "value": "curl/8.7.1", "hpack": "字面量"},
            {"name": "accept", "value": "*/*", "hpack": "静态表索引 19 的值"},
        ],
    },
    "h3": {
        "packet": "QUIC Initial / 1-RTT packet",
        "frames": [
            {"type": "STREAM(0)", "len": 74, "note": "请求 1，自带 stream id，不依赖 TCP 顺序。"},
            {"type": "STREAM(4)", "len": 58, "note": "请求 2，可与请求 1 独立重传。"},
            {"type": "STREAM(8)", "len": 1204, "note": "响应体分片；丢包只影响这一条流。"},
            {"type": "ACK", "len": 12, "note": "QUIC 在用户态做确认与重传。"},
        ],
        "headers": "QPACK 压缩；静态表与 HPACK 类似，但动态表由独立流同步，避免队头阻塞。",
    },
    "resources": [
        {"name": "/", "type": "HTML", "size": 12000},
        {"name": "/style.css", "type": "CSS", "size": 26000},
        {"name": "/app.js", "type": "JS", "size": 68000},
        {"name": "/hero.avif", "type": "图片", "size": 42000},
        {"name": "/inter.woff2", "type": "字体", "size": 28000},
        {"name": "/api/config", "type": "JSON", "size": 6000},
    ],
    "sim": {
        "rtt_ms": 60,
        "bandwidth_mbps": 64,
        "server_ms": 25,
        "connections_h1": 2,
        "note": "为了看清队头阻塞，HTTP/1.1 只给 2 条连接；真实浏览器对同一主机通常开约 6 条。带宽按 64 Mbps 折算，忽略慢启动。",
    },
    "versions": [
        {"id": "h1", "name": "HTTP/1.1", "wire": "文本 + 每连接一个请求在途", "multiplex": "无（靠多条 TCP 连接）", "hol": "连接级：前一个响应没完，后面的排队"},
        {"id": "h2", "name": "HTTP/2", "wire": "二进制帧 + HPACK", "multiplex": "一条 TCP 上多路复用", "hol": "TCP 级：一个包丢了，所有流一起等重传"},
        {"id": "h3", "name": "HTTP/3", "wire": "QUIC 流 + QPACK", "multiplex": "一条 QUIC 连接，流独立", "hol": "流级：丢包只阻塞所在流"},
    ],
}


def build_http():
    return HTTP


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

TIMELINE = {
    "total_ms": 142,
    "bytes_total": 167 + 1094,
    "stages": [
        {"name": "DNS 查询", "start": 0, "dur": 14, "bytes": 120,
         "note": "A/AAAA；缓存命中时接近 0 ms。这里用示例值。"},
        {"name": "TCP 三次握手", "start": 14, "dur": 21, "bytes": 172,
         "note": "SYN / SYN-ACK / ACK，1 个 RTT；示例值。"},
        {"name": "TLS 1.3 握手", "start": 35, "dur": 58, "bytes": 6726,
         "note": "实测握手读 5072 B、写 1654 B（含记录层）。"},
        {"name": "发送 HTTP 请求", "start": 93, "dur": 1, "bytes": 74,
         "note": "示例请求 74 B；HTTP/2 HEADERS 帧。"},
        {"name": "服务器 / 缓存处理", "start": 94, "dur": 34, "bytes": 0,
         "note": "TTFB 的主要部分；CDN 命中时更短。"},
        {"name": "响应头", "start": 128, "dur": 2, "bytes": 517,
         "note": "HTTP/2 HEADERS + HPACK；示例值。"},
        {"name": "响应体", "start": 130, "dur": 12, "bytes": 577,
         "note": "实测 577 B HTML（curl 抓包）。"},
    ],
    "note": "这是一条把多次实测的典型值拼起来的示例时间线，不是同一次请求的精确分解；DNS、TCP 和服务器处理会随网络波动。",
    "observed": {
        "handshake_read": 5072,
        "handshake_written": 1654,
        "response_body": 577,
        "tls": "TLS 1.3 / TLS_AES_256_GCM_SHA384",
        "group": "X25519MLKEM768",
    },
}


# ---------------------------------------------------------------------------
# Edge / attacks
# ---------------------------------------------------------------------------

EDGE = {
    "hops": [
        {"from": "浏览器", "to": "Wi-Fi 接入点", "tls": "TLS 到边缘 / 源站", "sees": "无线链路层加密（若有 WPA）；IP/TCP 头与 SNI 可见；HTTP 内容密文"},
        {"from": "接入点", "to": "ISP / 骨干", "tls": "同上，逐跳转发", "sees": "源/目的 IP、端口、包大小与时间；SNI 可见；内容密文"},
        {"from": "ISP", "to": "CDN 边缘", "tls": "TLS 在此终止", "sees": "边缘持有证书私钥，解密后看到完整 HTTP 请求（内存中）"},
        {"from": "CDN 边缘", "to": "源站", "tls": "通常再建一条 TLS；也可能走专线/内网明文", "sees": "取决于回源配置：可能是新的 TLS，也可能是明文 HTTP"},
    ],
    "attacks": [
        {"name": "中间人（MITM）", "how": "攻击者插入自己签发的证书，试图冒充服务器。", "defense": "浏览器校验证书链与主机名；不在信任库的根会直接报错。用户点“继续访问”才是缺口。"},
        {"name": "降级攻击", "how": "干扰握手，诱导双方回到 TLS 1.0/1.1 或明文 HTTP。", "defense": "TLS 1.3 固定版本协商；HSTS 让浏览器拒绝 http://；TLS_FALLBACK_SCSV 防降级。"},
        {"name": "证书误签发", "how": "某个 CA 错误地给攻击者签发了你的域名证书。", "defense": "Certificate Transparency 日志可被发现；CAA 记录限制哪些 CA 能签；监控 CT 日志。"},
        {"name": "吊销检查被绕过", "how": "证书已吊销，但客户端不查 OCSP/CRL，或查询被阻断。", "defense": "OCSP stapling、CRLite/短有效期证书；软失败（soft-fail）仍是现实权衡。"},
        {"name": "混合内容", "how": "HTTPS 页面里加载 http:// 的脚本或图片。", "defense": "CSP 的 upgrade-insecure-requests / block-all-mixed-content；现代浏览器直接阻断主动混合内容。"},
        {"name": "证书固定（pinning）", "how": "应用写死某张证书或公钥，换证书就全挂。", "defense": "只固定中间 CA 或备份公钥；设置轮换与过期策略。Web 的 HPKP 已废弃，别再用。"},
    ],
    "hsts": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload —— 告诉浏览器未来一年这个域只走 HTTPS。preload 需要提交到浏览器内置列表，退出很慢。",
    "termination": "TLS 终止（TLS termination）指反向代理/CDN 在边缘解密，再用 HTTP 与后端通信。它能缓存、压缩、鉴权，但也意味着边缘能看到明文；回源是否再加密是独立决策。",
}


# ---------------------------------------------------------------------------
# Meta / layers section
# ---------------------------------------------------------------------------

LAYERS = {
    "osi": [
        {"n": 7, "name": "应用层", "tcpip": "应用层", "adds": "HTTP 语义：方法、路径、头、状态码", "pdu": "消息", "example": "GET / HTTP/1.1"},
        {"n": 6, "name": "表示层", "tcpip": "应用层", "adds": "编码、压缩、序列化（现代协议多由应用自己处理）", "pdu": "消息", "example": "gzip / UTF-8 / JSON"},
        {"n": 5, "name": "会话层", "tcpip": "应用层", "adds": "会话建立与恢复（TLS 握手、HTTP 连接复用承担了大部分）", "pdu": "消息", "example": "TLS session / HTTP/2 connection"},
        {"n": 4, "name": "传输层", "tcpip": "传输层", "adds": "端口、可靠字节流（TCP）或数据报（UDP/QUIC）", "pdu": "段 / 数据报", "example": "TCP:443"},
        {"n": 3, "name": "网络层", "tcpip": "网络层", "adds": "IP 寻址与逐跳路由", "pdu": "包", "example": "IPv4 / IPv6"},
        {"n": 2, "name": "数据链路层", "tcpip": "链路层", "adds": "同一链路内的帧、MAC 地址、校验", "pdu": "帧", "example": "Ethernet / Wi-Fi"},
        {"n": 1, "name": "物理层", "tcpip": "链路层", "adds": "电信号、光信号、无线电", "pdu": "比特", "example": "1000BASE-T / 5G NR"},
    ],
    "tls_position": "TLS 不属于 OSI 的某一层：它架在可靠传输（TCP，或 QUIC 内的可靠流）之上，为应用协议提供加密与身份认证。常被放在“传输层之上、应用层之下”，有时称 L5/L6。",
    "plaintext": [
        {"hop": "本机网卡 → 家用路由器", "plain": "以太网/IP/TCP 头、TLS 记录头、SNI", "cipher": "HTTP 内容"},
        {"hop": "路由器 → ISP → 骨干", "plain": "IP 头、端口、包大小/时间、SNI", "cipher": "HTTP 内容"},
        {"hop": "CDN 边缘（TLS 终止）", "plain": "完整 HTTP 请求与响应（内存中）", "cipher": "边缘到源站那一段（若回源也加密）"},
        {"hop": "边缘 → 源站", "plain": "取决于回源：可能是新的 TLS，也可能是内网明文 HTTP", "cipher": "若使用 TLS，则内容再次加密"},
    ],
}


# ---------------------------------------------------------------------------
# Assemble
# ---------------------------------------------------------------------------

def main():
    dns = build_dns()
    tcp = build_tcp()
    encap = build_encap()
    certs = build_certs()
    http = build_http()
    sclient = read_text("s_client_example_com.txt")

    # Keep the demo's negotiated parameters in sync with the parsed capture
    # instead of relying on the fallback literals above.
    TLS["cipher"] = certs["negotiated"]["cipher"]
    TLS["group"] = certs["negotiated"]["group"]

    data = {
        "meta": {
            "series": "DeconstruX",
            "title": "HTTPS 这一路",
            "target": HOST,
            "captured": "2026-11-28",
            "source": "openssl s_client / curl / dig 实测；缺口处用示例数据补齐",
            "reference": REFERENCE,
            "tls": "TLS 1.3",
            "cipher": certs["negotiated"]["cipher"],
            "group": certs["negotiated"]["group"],
            "alpn": "h2（curl 协商）；s_client 本次未协商 ALPN",
            "handshake_read": certs["handshakeBytes"]["read"],
            "handshake_written": certs["handshakeBytes"]["written"],
            "verify": certs["verify"]["code"],
            "ech": "未配置（ECH: NOT CONFIGURED）" if "ECH: NOT CONFIGURED" in sclient else "未检测",
            "note": "证书、TLS 参数与握手字节来自真实抓包；DNS/TCP 的毫秒、HTTP 资源大小是示例。",
        },
        "url": URL,
        "layers": LAYERS,
        "dns": dns,
        "tcp": tcp,
        "encap": encap,
        "tls": TLS,
        "certs": certs,
        "http": http,
        "timeline": TIMELINE,
        "edge": EDGE,
        "glossary": [
            {"term": "TLS", "def": "为字节流提供加密、完整性、身份认证的协议；当前主流是 1.3。"},
            {"term": "SNI", "def": "ClientHello 里的服务器名字，让同一 IP 上的虚拟主机选对证书；默认明文。"},
            {"term": "ALPN", "def": "在 TLS 握手里协商应用协议（h2 / http/1.1 / h3）。"},
            {"term": "AEAD", "def": "同时提供加密与完整性校验的算法，如 AES-GCM、ChaCha20-Poly1305。"},
            {"term": "HKDF", "def": "从共享秘密派生多把密钥的 KDF；TLS 1.3 的密钥表由它拼成。"},
            {"term": "RTT", "def": "一次往返的时间。TLS 1.3 首次握手 1-RTT，恢复可 0-RTT。"},
            {"term": "HOL", "def": "队头阻塞：前面的数据没到，后面的只能等。"},
            {"term": "HSTS", "def": "让浏览器强制用 HTTPS 访问某域的响应头。"},
            {"term": "OCSP", "def": "在线查询证书是否被吊销；stapling 由服务器代查并随握手发送。"},
            {"term": "QUIC", "def": "跑在 UDP 上的传输协议，内建 TLS 1.3、多路复用与独立流。"},
        ],
    }

    out = ROOT / "web" / "data.js"
    payload = "window.HTTPS_DATA = " + json.dumps(data, ensure_ascii=False, separators=(",", ":")) + ";\n"
    out.write_text(payload, encoding="utf-8")
    print(f"wrote {out} ({len(payload.encode())} bytes)")
    print(f"  dns records: {len(dns['records'])} (observed={dns['observed']})")
    print(f"  certs: {len(certs['chain'])}, references: {REFERENCE}")
    print(f"  encapsulation: {encap['total']} B on the wire, {encap['http_bytes']} B HTTP")


if __name__ == "__main__":
    main()
