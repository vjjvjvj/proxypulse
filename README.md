# ProxyPulse

Zero-dependency Python CLI for testing **proxy exit-IP purity, multi-run stability/jitter, Clash/Mihomo YAML profiles, and AI API endpoint reachability** (`api.x.ai`, `api.openai.com`, `generativelanguage.googleapis.com`, `x.com`, `github.com`).

> 零第三方依赖的 Python 命令行工具：一键实测代理真实出口 IP、住宅/机房归属、多轮丢包与延迟抖动、Clash/Mihomo YAML 节点解析，以及 Grok / OpenAI / Gemini / X 等 AI 接口连通性（所有日志与报表自动脱敏账密）。

## Features

- **Zero runtime dependencies**: pure Python 3.9+ standard library (`urllib`, `concurrent.futures`, `statistics`).
- **Multi-run stability & stickiness**: sends `N` sequential IP probes to measure loss rate, `min / median / p95 / max` latency, and detects whether an exit IP is static (`sticky`) or rotating.
- **Exit-IP purity metadata**: reports country, city, ASN, ISP, and `residential/isp` vs `datacenter` vs `proxy/vpn` classification.
- **AI & developer endpoint matrix**: concurrently checks reachability for `grok` (`api.x.ai`), `x` (`x.com`), `openai`, `gemini`, `github`, `cloudflare`, or any custom URL.
- **Direct Clash/Mihomo YAML support**: reads block-style and inline flow-style `proxies:` entries without requiring `PyYAML`, automatically redacting credentials in every output.
- **Automation-friendly outputs**: clean terminal summary, `--format json`, and `--format markdown`.

## Quick Start

```bash
git clone https://github.com/vjjvjvj/proxypulse.git
cd proxypulse
pip install -e .
```

### 1. Check direct egress or a single proxy

```bash
# Test direct network + Grok / X / GitHub reachability
proxypulse check --runs 5 --targets grok,x,github

# Test an HTTP/HTTPS proxy and output Markdown table
proxypulse check \
  --proxy http://127.0.0.1:18808 \
  --label "US-ATT-Austin" \
  --runs 5 \
  --targets grok,x,openai,gemini \
  --format markdown
```

### 2. Benchmark HTTP/HTTPS proxies directly from a Clash YAML file

```bash
proxypulse from-clash ./clash-profile.yaml --runs 5 --limit 3 --format json
```

#
### 3. Optional AI-assisted diagnosis with xAI Grok API

```bash
export XAI_API_KEY="your-xai-api-key"
proxypulse check --proxy http://127.0.0.1:18808 --targets grok,x,github --grok-diagnose --grok-model grok-4
```

Only redacted metrics (zero proxy passwords or tokens) are sent to `https://api.x.ai/v1/chat/completions` to generate concise stability and routing recommendations.

## Example Output

```text
=== US-ATT-Austin (http://127.0.0.1:18808) ===
  Exit IP   : 75.27.133.252 [residential/isp, sticky]
  ISP / ASN : AT&T Enterprises, LLC | AS7018 AT&T Enterprises, LLC | Austin, Texas, United States
  Stability : 5/5 OK (loss 0.0%) | min=648ms median=665ms p95=864ms max=864ms
  Targets   :
    - grok       [OK  ] HTTP 401       (412ms)
    - x          [OK  ] HTTP 200       (1180ms)
    - github     [OK  ] HTTP 200       (390ms)
```

## Development & Tests

```bash
python -m unittest test_proxypulse.py -v
```

## License

MIT License © 2026 [vjjvjvj](https://github.com/vjjvjvj)
