# HTTPS 这一路：从 URL 到加密的 HTTP

DeconstruX 系列的一个独立中文解释页。它把一次 HTTPS 请求按发生顺序拆成九段：分层、URL 与 DNS、TCP、逐层封装、TLS 1.3、证书链、HTTP/1.1 → 2 → 3、CDN 与攻击面、完整时间线。所有图表和演示都在浏览器本地运行，不需要网络，也没有第三方依赖。

页面：`web/index.html`（直接双击或起一个静态服务器即可）。

## 四个交互演示

1. **封装浏览器**（第 04 节）：点击 Ethernet / IPv4 / TCP / TLS / HTTP，查看每层头部字段、字节数，以及每个字段是明文、密文还是可见元数据。同时给出 166 B 线上请求的字节预算。
2. **TLS 1.3 握手步进器**（第 05 节）：10 步时序图，逐条显示消息方向、是否加密、密钥状态和旁观者能看到什么。可切换 **1-RTT 完整握手** 与 **0-RTT 会话恢复**，自动播放，并观察 SNI 在哪个阶段暴露。
3. **证书链检查器**（第 06 节）：实测的 4 张证书链，点击任意证书查看字段；切换正常链、已过期、主机名不符、缺少中间证书四个预设，检查主机名、有效期、签名链和信任锚。可把校验时钟拨到 2028 年观察过期。
4. **HTTP/1.1 vs HTTP/2 vs HTTP/3**（第 07 节）：同样 6 个资源，调节丢包率与 RTT，比较 HTTP/1.1 的连接排队、HTTP/2 的 TCP 级队头阻塞、HTTP/3 的独立流。另有同一请求的三种头部写法切换。

另外还有 URL 实时拆解、DNS 解析阶梯和拥塞窗口曲线。

## 快速开始

```bash
# 在仓库根目录
python3 -m http.server 8816 -d web
# 打开 http://localhost:8816/
```

页面只用原生 HTML/CSS/JS，`file://` 打开也能工作（数据是 `web/data.js` 里的全局变量，没有 fetch）。

## 数据来源

`data/` 保存了 2026-11-28 对 `example.com` 的一次真实抓包：

| 文件 | 内容 |
| --- | --- |
| `s_client_example_com.txt` | `openssl s_client -showcerts` 的完整输出：TLS 1.3、套件、握手字节、证书链 |
| `chain.txt` | 从抓包中拆出的每张证书的 `openssl x509 -text` |
| `curl_example_com.txt` | `curl -v`：ALPN h2、请求/响应头、577 B 响应体 |
| `dns_answers.txt` | `dig +noall +answer` 的 A / AAAA / NS 记录 |

抓包只包含公开证书、公开响应头和 DNS 记录，**不包含私钥、Cookie、Authorization 或会话票据**。证书链为 Cloudflare 签发、SSL.com 根（AAA Certificate Services 交叉签名），共 4 张。

`web/data.js` 由 `scripts/build_data.py` 生成：它解析上述文本；文件缺失时退回到明确标注的示例数据。页面中的 DNS/TCP 毫秒、HTTP 资源大小是示例，TLS 参数、握手字节和响应体大小来自真实抓包。

## 重新生成与测试

```bash
# 使用仓库里已有的虚拟环境（numpy 不是本页必需，但统一用它跑脚本）
../neural-network/.venv/bin/python scripts/build_data.py
../neural-network/.venv/bin/python -m unittest discover -s tests -v

node --check web/app.js
```

测试覆盖：

- DNS 答案表解析、按类型筛选、坏行忽略；
- TCP 头字段、标志位、短包拒绝；
- TLS 记录头、握手类型、application_data 加密标记；
- 证书文本解析（SAN、有效期、OCSP/CRL、CA 标志）、OpenSSL 日期、通配符主机名；
- 真实 4 张证书链在抓包时刻的完整校验；
- HTTP 请求/响应头解析、重复头、大小写不敏感查找、坏头拒绝。

## 目录结构

```
https-stack/
├── web/
│   ├── index.html      页面结构（9 个章节 + 小结）
│   ├── style.css       暗色纸张视觉、响应式布局
│   ├── app.js          全部交互与 Canvas 绘制（无依赖）
│   └── data.js         构建产物：window.HTTPS_DATA
├── scripts/
│   ├── stacklib.py     纯标准库的 DNS/TCP/TLS/HTTP/证书解析器
│   └── build_data.py   读取 data/ 抓包，生成 web/data.js
├── tests/
│   └── test_stack.py   unittest，16 个用例
├── data/               抓包原文与证书文本
└── .github/workflows/pages.yml
```

## 简化与边界

这一页是解释器，不是协议实现。以下地方刻意简化，避免让读者把示意图当成规范：

- **TLS 密钥表**只保留 `early_secret → handshake_secret → master_secret → application traffic` 的主干；真实 HKDF 还包含 `resumption_master_secret`、`finished_key`、每条记录的 nonce 递增等。公式中的 `transcript_hash` 在每一步都不同，页面没有展开。
- **0-RTT** 只展示“PSK + 早期数据”的交互，不涉及 anti-replay 的具体实现（单次票据、时间窗、服务器状态）。文字明确说明早期数据没有前向保密、可能被重放，只适合幂等请求。
- **拥塞控制**画的是教科书式慢启动 / 拥塞避免 / 丢包减半；真实系统可能是 CUBIC、BBR 等，初始窗口、ssthresh 和恢复行为都不同。
- **证书校验**：页面检查主机名、有效期、Issuer/Subject 链接和信任锚，并展示抓包时 `openssl` 的验证码；**没有在浏览器里做密码学验签**。真实浏览器还会检查 Key Usage、EKU、吊销状态和 CT。`*.example.com` 的通配符规则也只覆盖常见的一级标签情形。
- **证书链**的“根”是交叉签名的 SSL.com 根，页面同时说明最终信任锚是 AAA Certificate Services；这不是所有站点链的通用形状。
- **HTTP 时间线**把 HTTP/1.1 限制为 2 条连接以放大排队现象（真实浏览器约 6 条），带宽固定为 64 Mbps，忽略慢启动、优先级、缓存和服务器并发。丢包用固定阈值触发，不是随机过程。
- **完整请求时间线**是“把多次实测的典型值拼在一起”的示例，不是同一次请求的逐毫秒 trace；只有 TLS 握手读/写字节和 577 B 响应体来自本次抓包。
- **DNS 解析阶梯**的毫秒是示例；真实缓存命中、anycast 距离和解析器策略会让差别很大。DoH 只隐藏查询内容，不隐藏连接的解析器。
- **OSI 七层**是教学模型；TLS 的层位没有唯一答案，页面把它画在传输层与应用层之间，并注明 HTTP/3 把 TLS 嵌入 QUIC。
- 没有实现证书吊销的在线查询、OCSP stapling 验证、ECH 解密或 HTTP/3 的真实传输；这些只做概念说明。

## 许可

MIT。见 [LICENSE](LICENSE)。
