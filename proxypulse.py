#!/usr/bin/env python3
"""ProxyPulse: Zero-dependency CLI for proxy exit-IP purity, stability jitter, Clash YAML parsing, and AI API reachability."""

from __future__ import annotations

__version__ = "0.1.0"



import re
from dataclasses import dataclass
from pathlib import Path
from typing import List


@dataclass(frozen=True)
class ClashProxy:
    name: str
    proxy_type: str
    server: str
    port: int
    tls: bool = False
    username: str = ""
    password: str = ""

    def to_url(self) -> str:
        if self.proxy_type.lower() in ("http", "https"):
            scheme = "https" if (self.tls or self.proxy_type.lower() == "https") else "http"
        elif self.proxy_type.lower().startswith("socks"):
            scheme = "socks5h"
        else:
            scheme = self.proxy_type.lower()
        auth = f"{self.username}:{self.password}@" if (self.username or self.password) else ""
        return f"{scheme}://{auth}{self.server}:{self.port}"

    def redacted_url(self) -> str:
        return redact_proxy_url(self.to_url())


def redact_proxy_url(url: str) -> str:
    """Mask any user:pass credentials inside a proxy URL before logging or display."""
    if not url:
        return "DIRECT"
    return re.sub(r"://([^:@/\s]+):([^@/\s]*)@", "://***:***@", url)


def _strip_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val


def parse_clash_proxies(text: str) -> List[ClashProxy]:
    """Parse standard block-style Clash/Mihomo `proxies:` entries without PyYAML."""
    proxies: List[ClashProxy] = []
    in_proxies = False
    current: dict[str, str] = {}

    def flush() -> None:
        if current.get("server") and current.get("port"):
            try:
                port = int(current["port"])
            except ValueError:
                return
            proxies.append(
                ClashProxy(
                    name=current.get("name", f"{current['server']}:{port}"),
                    proxy_type=current.get("type", "http"),
                    server=current["server"],
                    port=port,
                    tls=current.get("tls", "false").lower() == "true",
                    username=current.get("username", ""),
                    password=current.get("password", ""),
                )
            )

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if re.match(r"^proxies\s*:", line):
            in_proxies = True
            continue
        if in_proxies and not line.startswith((" ", "\t", "-")):
            flush()
            current = {}
            in_proxies = False
            continue
        if not in_proxies:
            continue

        stripped = line.lstrip()
        if stripped.startswith("- "):
            flush()
            current = {}
            stripped = stripped[2:].strip()
            # Handle inline flow-style `{ name: ..., type: http, server: ..., port: ... }`
            if stripped.startswith("{") and stripped.endswith("}"):
                inner = stripped[1:-1]
                for part in inner.split(","):
                    if ":" in part:
                        k, v = part.split(":", 1)
                        current[k.strip().lower()] = _strip_quotes(v)
                flush()
                current = {}
                continue

        if ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip().lower()
            if key in ("name", "type", "server", "port", "tls", "username", "password"):
                current[key] = _strip_quotes(v)

    flush()
    return proxies


def load_clash_file(path: str | Path) -> List[ClashProxy]:
    return parse_clash_proxies(Path(path).read_text(encoding="utf-8"))



import json
import os
import statistics
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Sequence


DEFAULT_UA = "ProxyPulse/0.1 (+https://github.com/vjjvjvj/proxypulse)"

BUILTIN_TARGETS: Dict[str, str] = {
    "grok": "https://api.x.ai/v1/models",
    "x": "https://x.com/i/flow/login",
    "openai": "https://api.openai.com/v1/models",
    "gemini": "https://generativelanguage.googleapis.com/",
    "github": "https://api.github.com/zen",
    "cloudflare": "https://1.1.1.1/cdn-cgi/trace",
}


@dataclass
class RunSample:
    run_index: int
    ok: bool
    latency_ms: float
    exit_ip: Optional[str] = None
    error: Optional[str] = None


@dataclass
class IpMetadata:
    ip: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    isp: str = ""
    org: str = ""
    asn: str = ""
    hosting: Optional[bool] = None
    proxy_flag: Optional[bool] = None
    classification: str = "unknown"


@dataclass
class TargetResult:
    name: str
    url: str
    ok: bool
    http_status: Optional[int]
    latency_ms: float
    error: Optional[str] = None


@dataclass
class ProxyReport:
    label: str
    proxy_redacted: str
    runs_requested: int
    runs_succeeded: int
    loss_pct: float
    min_ms: Optional[float]
    median_ms: Optional[float]
    p95_ms: Optional[float]
    max_ms: Optional[float]
    unique_exit_ips: List[str]
    ip_sticky: bool
    ip_meta: IpMetadata = field(default_factory=IpMetadata)
    targets: List[TargetResult] = field(default_factory=list)
    samples: List[RunSample] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _build_opener(proxy_url: Optional[str]) -> urllib.request.OpenerDirector:
    if proxy_url:
        handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        return urllib.request.build_opener(handler)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_get(
    url: str,
    proxy_url: Optional[str] = None,
    timeout: float = 10.0,
) -> tuple[int, str, float]:
    opener = _build_opener(proxy_url)
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA})
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            return resp.status, body, (time.perf_counter() - t0) * 1000.0
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(4096).decode("utf-8", "replace")
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return exc.code, body, (time.perf_counter() - t0) * 1000.0


def classify_ip(hosting: Optional[bool], proxy_flag: Optional[bool], isp: str) -> str:
    isp_low = (isp or "").lower()
    dc_hints = ("amazon", "aws", "google cloud", "digitalocean", "hetzner", "ovh", "vultr", "linode", "racknerd", "datacamp", "colo")
    if proxy_flag is True:
        return "proxy/vpn"
    if hosting is True or any(h in isp_low for h in dc_hints):
        return "datacenter"
    if hosting is False:
        return "residential/isp"
    return "unknown"


def fetch_ip_metadata(ip: str, timeout: float = 8.0) -> IpMetadata:
    if not ip:
        return IpMetadata()
    url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,hosting,proxy,query"
    try:
        status, body, _ = _http_get(url, proxy_url=None, timeout=timeout)
        if status == 200:
            data = json.loads(body)
            if data.get("status") == "success":
                isp = data.get("isp", "")
                hosting = data.get("hosting")
                proxy_flag = data.get("proxy")
                return IpMetadata(
                    ip=data.get("query", ip),
                    country=data.get("country", ""),
                    region=data.get("regionName", ""),
                    city=data.get("city", ""),
                    isp=isp,
                    org=data.get("org", ""),
                    asn=data.get("as", ""),
                    hosting=hosting,
                    proxy_flag=proxy_flag,
                    classification=classify_ip(hosting, proxy_flag, isp),
                )
    except Exception:
        pass
    return IpMetadata(ip=ip)


def probe_target(name: str, url: str, proxy_url: Optional[str], timeout: float) -> TargetResult:
    t0 = time.perf_counter()
    try:
        status, _, ms = _http_get(url, proxy_url=proxy_url, timeout=timeout)
        # 200-499 except 403/429 still proves TLS + API gateway reachability (e.g., 401 on auth-only APIs)
        reachable = 200 <= status < 500 and status not in (403, 407, 429)
        return TargetResult(name=name, url=url, ok=reachable, http_status=status, latency_ms=round(ms, 1))
    except Exception as exc:
        return TargetResult(
            name=name,
            url=url,
            ok=False,
            http_status=None,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            error=str(exc)[:140],
        )


def percentile(values: Sequence[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((p / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(len(ordered) - 1, idx))
    return ordered[idx]


def check_proxy(
    proxy_url: Optional[str] = None,
    *,
    label: str = "DIRECT",
    runs: int = 5,
    timeout: float = 10.0,
    ip_echo_url: str = "https://api.ipify.org?format=json",
    targets: Optional[Dict[str, str]] = None,
    lookup_ip_meta: bool = True,
) -> ProxyReport:
    samples: List[RunSample] = []
    latencies: List[float] = []
    exit_ips: List[str] = []

    for i in range(1, max(1, runs) + 1):
        t0 = time.perf_counter()
        try:
            status, body, ms = _http_get(ip_echo_url, proxy_url=proxy_url, timeout=timeout)
            if status != 200:
                samples.append(RunSample(i, False, round(ms, 1), error=f"HTTP {status}"))
                continue
            ip = ""
            try:
                parsed = json.loads(body)
                ip = str(parsed.get("ip", "")).strip()
            except json.JSONDecodeError:
                ip = body.strip().splitlines()[0].strip() if body.strip() else ""
            if not ip:
                samples.append(RunSample(i, False, round(ms, 1), error="Empty IP response"))
                continue
            samples.append(RunSample(i, True, round(ms, 1), exit_ip=ip))
            latencies.append(round(ms, 1))
            if ip not in exit_ips:
                exit_ips.append(ip)
        except Exception as exc:
            ms = (time.perf_counter() - t0) * 1000.0
            samples.append(RunSample(i, False, round(ms, 1), error=str(exc)[:140]))

    succeeded = len(latencies)
    loss_pct = round((1.0 - succeeded / max(1, runs)) * 100.0, 1)

    ip_meta = fetch_ip_metadata(exit_ips[0], timeout=timeout) if (lookup_ip_meta and exit_ips) else IpMetadata(ip=exit_ips[0] if exit_ips else "")

    target_results: List[TargetResult] = []
    if targets:
        with ThreadPoolExecutor(max_workers=min(6, len(targets))) as pool:
            futs = {pool.submit(probe_target, name, url, proxy_url, timeout): name for name, url in targets.items()}
            by_name: Dict[str, TargetResult] = {}
            for fut in as_completed(futs):
                res = fut.result()
                by_name[res.name] = res
            target_results = [by_name[k] for k in targets if k in by_name]

    return ProxyReport(
        label=label,
        proxy_redacted=redact_proxy_url(proxy_url or ""),
        runs_requested=runs,
        runs_succeeded=succeeded,
        loss_pct=loss_pct,
        min_ms=round(min(latencies), 1) if latencies else None,
        median_ms=round(statistics.median(latencies), 1) if latencies else None,
        p95_ms=round(percentile(latencies, 95), 1) if latencies else None,
        max_ms=round(max(latencies), 1) if latencies else None,
        unique_exit_ips=exit_ips,
        ip_sticky=(len(exit_ips) == 1),
        ip_meta=ip_meta,
        targets=target_results,
        samples=samples,
    )



import json
from typing import Sequence



def format_json(reports: Sequence[ProxyReport]) -> str:
    payload = [r.to_dict() for r in reports]
    return json.dumps(payload[0] if len(payload) == 1 else payload, ensure_ascii=False, indent=2)


def format_markdown(reports: Sequence[ProxyReport]) -> str:
    lines = [
        "| Label | Exit IP | Location / ISP | Type | Success | Median | P95 | Targets |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in reports:
        ip = r.ip_meta.ip or (r.unique_exit_ips[0] if r.unique_exit_ips else "-")
        loc_parts = [p for p in (r.ip_meta.country, r.ip_meta.city, r.ip_meta.isp) if p]
        loc = " / ".join(loc_parts) if loc_parts else "-"
        med = f"{r.median_ms:.0f}ms" if r.median_ms is not None else "-"
        p95 = f"{r.p95_ms:.0f}ms" if r.p95_ms is not None else "-"
        succ = f"{r.runs_succeeded}/{r.runs_requested} ({100.0 - r.loss_pct:.0f}%)"
        if r.targets:
            t_str = ", ".join(
                f"{t.name}:{'OK' if t.ok else 'FAIL'}({t.http_status or 'ERR'})"
                for t in r.targets
            )
        else:
            t_str = "-"
        lines.append(
            f"| {r.label} | `{ip}` | {loc} | {r.ip_meta.classification} | {succ} | {med} | {p95} | {t_str} |"
        )
    return "\n".join(lines)


def format_text(reports: Sequence[ProxyReport]) -> str:
    blocks = []
    for r in reports:
        ip = r.ip_meta.ip or (r.unique_exit_ips[0] if r.unique_exit_ips else "NONE")
        sticky = "sticky" if r.ip_sticky else f"rotating ({len(r.unique_exit_ips)} IPs)"
        loc = ", ".join(p for p in (r.ip_meta.city, r.ip_meta.region, r.ip_meta.country) if p) or "unknown"
        header = [
            f"=== {r.label} ({r.proxy_redacted}) ===",
            f"  Exit IP   : {ip} [{r.ip_meta.classification}, {sticky}]",
            f"  ISP / ASN : {r.ip_meta.isp or 'unknown'} | {r.ip_meta.asn or 'unknown'} | {loc}",
            f"  Stability : {r.runs_succeeded}/{r.runs_requested} OK (loss {r.loss_pct:.1f}%)"
            + (
                f" | min={r.min_ms:.0f}ms median={r.median_ms:.0f}ms p95={r.p95_ms:.0f}ms max={r.max_ms:.0f}ms"
                if r.median_ms is not None
                else ""
            ),
        ]
        if r.targets:
            header.append("  Targets   :")
            for t in r.targets:
                badge = "OK  " if t.ok else "FAIL"
                detail = f"HTTP {t.http_status}" if t.http_status is not None else (t.error or "error")
                header.append(f"    - {t.name:<10} [{badge}] {detail:<14} ({t.latency_ms:.0f}ms)")
        blocks.append("\n".join(header))
    return "\n\n".join(blocks)



import argparse
import sys
from typing import Dict, List, Optional, Sequence





GROK_CHAT_URL = "https://api.x.ai/v1/chat/completions"
DEFAULT_GROK_MODEL = "grok-4"


def diagnose_with_grok(
    reports: Sequence[ProxyReport],
    *,
    api_key: str,
    model: str = DEFAULT_GROK_MODEL,
    endpoint: str = GROK_CHAT_URL,
    timeout: float = 25.0,
) -> str:
    """Ask xAI Grok API for concise egress health & routing recommendations based on redacted reports."""
    if not api_key:
        raise ValueError("XAI_API_KEY is required for --grok-diagnose")
    summary_payload = [
        {
            "label": r.label,
            "exit_ip": r.ip_meta.ip,
            "classification": r.ip_meta.classification,
            "isp": r.ip_meta.isp,
            "country": r.ip_meta.country,
            "loss_pct": r.loss_pct,
            "median_ms": r.median_ms,
            "p95_ms": r.p95_ms,
            "ip_sticky": r.ip_sticky,
            "targets": [{"name": t.name, "ok": t.ok, "status": t.http_status, "ms": t.latency_ms} for t in r.targets],
        }
        for r in reports
    ]
    body = json.dumps(
        {
            "model": model,
            "temperature": 0.2,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a concise network reliability engineer. Analyze proxy benchmark JSON and return 3 short actionable bullet points on stability, IP classification, and AI API routing.",
                },
                {
                    "role": "user",
                    "content": json.dumps(summary_payload, ensure_ascii=False),
                },
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": DEFAULT_UA,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read(131072).decode("utf-8", "replace"))
    choices = data.get("choices") or []
    if not choices:
        return "No diagnosis returned by Grok API."
    return str(choices[0].get("message", {}).get("content", "")).strip()


def resolve_targets(spec: Optional[str]) -> Dict[str, str]:
    if not spec:
        return {}
    out: Dict[str, str] = {}
    for raw in spec.split(","):
        item = raw.strip()
        if not item:
            continue
        key = item.lower()
        if key == "all":
            out.update(BUILTIN_TARGETS)
        elif key in BUILTIN_TARGETS:
            out[key] = BUILTIN_TARGETS[key]
        elif item.startswith(("http://", "https://")):
            out[item] = item
        else:
            raise ValueError(
                f"Unknown target '{item}'. Use built-ins ({', '.join(BUILTIN_TARGETS)}, all) or a full https:// URL."
            )
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proxypulse",
        description="Zero-dependency CLI for proxy exit-IP purity, multi-run stability, Clash YAML parsing, and AI API reachability.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--runs", type=int, default=5, help="Consecutive IP echo probes per proxy (default: 5)")
        p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default: 10)")
        p.add_argument(
            "--targets",
            default="grok,x,github",
            help="Comma-separated target presets (grok,x,openai,gemini,github,cloudflare,all) or custom URLs; pass '' to skip",
        )
        p.add_argument("--no-meta", action="store_true", help="Skip ASN/ISP metadata lookup")
        p.add_argument("--format", choices=("text", "json", "markdown"), default="text", help="Output format")
        p.add_argument("--grok-diagnose", action="store_true", help="Send redacted benchmark summary to xAI Grok API (requires XAI_API_KEY)")
        p.add_argument("--grok-model", default=DEFAULT_GROK_MODEL, help="xAI Grok model name (default: grok-4)")

    p_check = sub.add_parser("check", help="Benchmark a single proxy URL or direct egress")
    p_check.add_argument("--proxy", default="", help="Proxy URL (e.g. http://127.0.0.1:7890). Omit for DIRECT egress.")
    p_check.add_argument("--label", default="", help="Human-readable label for this endpoint")
    add_common(p_check)

    p_clash = sub.add_parser("from-clash", help="Parse and benchmark HTTP/HTTPS proxies from a Clash/Mihomo YAML file")
    p_clash.add_argument("file", help="Path to Clash YAML config")
    p_clash.add_argument("--limit", type=int, default=5, help="Maximum HTTP/HTTPS proxies to benchmark (default: 5)")
    add_common(p_clash)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        targets = resolve_targets(args.targets)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    reports: List[ProxyReport] = []
    if args.command == "check":
        proxy_url = args.proxy.strip() or None
        label = args.label.strip() or ("DIRECT" if not proxy_url else "PROXY")
        reports.append(
            check_proxy(
                proxy_url,
                label=label,
                runs=args.runs,
                timeout=args.timeout,
                targets=targets,
                lookup_ip_meta=not args.no_meta,
            )
        )
    elif args.command == "from-clash":
        proxies = load_clash_file(args.file)
        http_proxies = [p for p in proxies if p.proxy_type.lower() in ("http", "https")]
        if not http_proxies:
            print("No HTTP/HTTPS proxies found in Clash YAML.", file=sys.stderr)
            return 1
        for px in http_proxies[: max(1, args.limit)]:
            reports.append(
                check_proxy(
                    px.to_url(),
                    label=px.name,
                    runs=args.runs,
                    timeout=args.timeout,
                    targets=targets,
                    lookup_ip_meta=not args.no_meta,
                )
            )

    if args.format == "json":
        print(format_json(reports))
    elif args.format == "markdown":
        print(format_markdown(reports))
    else:
        print(format_text(reports))
    if getattr(args, "grok_diagnose", False):
        api_key = os.environ.get("XAI_API_KEY", "").strip()
        if not api_key:
            print("Error: --grok-diagnose requires XAI_API_KEY environment variable.", file=sys.stderr)
            return 2
        try:
            diagnosis = diagnose_with_grok(reports, api_key=api_key, model=args.grok_model)
            print("\n--- Grok AI Diagnosis ---")
            print(diagnosis)
        except Exception as exc:
            print(f"Grok diagnosis error: {exc}", file=sys.stderr)
    return 0 if any(r.runs_succeeded > 0 for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
