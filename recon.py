#!/usr/bin/env python3
"""
recon.py — passive-first recon for one program, gated by scope_gate on
every single candidate before it is touched.

Pipeline:
  1. Subdomain discovery for a seed domain. Uses `subfinder` if it is
     installed (many passive sources, maintained by ProjectDiscovery) —
     and only falls back to this script's own built-in certificate-
     transparency lookup (crt.sh) if subfinder is not on PATH or fails.
     Either way, this step makes no request to the target itself.
  2. Every candidate (the seed domain plus whatever was discovered) is
     checked against the scope file with the exact same logic as
     scope_gate.py. Anything DENIED is skipped right there and logged —
     it is never resolved or probed.
  3. Each ALLOWED candidate is resolved over DNS.
  4. Each one that resolves gets one HTTP(S) fingerprint. Uses `httpx`
     (ProjectDiscovery) in one batch call if installed; otherwise this
     script sends one plain request per host itself, with a delay
     between them.

Prefer the real tools: install subfinder and httpx (e.g. via `go install
github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` and
.../httpx/cmd/httpx@latest, or Termux/apt packages if available) and this
script uses them automatically — no flag needed. Nothing here re-implements
what they already do well; the built-in fallback exists only so this
script still works with zero extra installs.

What this does not do, with or without those tools: no fuzzing, no
wordlist brute-forcing, no vulnerability templates or payloads, no form
submission, no retries beyond one attempt per host. By default it probes
at most --max-hosts hosts, and identifies itself with a plain, honest
User-Agent so a program owner can see it in their logs.

Usage:
    python3 recon.py SCOPE_FILE SEED_DOMAIN [--out report.json]
                      [--max-hosts 40] [--delay 1.0]
                      [--user-agent "scopedesk-recon/1.0"]

Every scope verdict is appended to scope_gate.log next to the scope
file — the same audit trail scope_gate.py itself writes to.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from scope_gate import Scope, check_scope, log_check

DEFAULT_USER_AGENT = "scopedesk-recon/1.0 (+authorized security testing)"
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


# --------------------------------------------------------------------------- #
# Pure helpers — no network, fully unit-testable
# --------------------------------------------------------------------------- #

def parse_crtsh_entries(entries: list) -> set:
    """Turn crt.sh's raw JSON rows into a clean set of lowercase hostnames."""
    hosts = set()
    for entry in entries:
        name_value = entry.get("name_value", "") if isinstance(entry, dict) else ""
        for line in str(name_value).splitlines():
            host = line.strip().lower().lstrip("*.")
            if host and " " not in host:
                hosts.add(host)
    return hosts


def extract_title(body: bytes) -> Optional[str]:
    match = TITLE_RE.search(body)
    if not match:
        return None
    title = re.sub(rb"\s+", b" ", match.group(1)).strip()
    if not title:
        return None
    return title.decode("utf-8", errors="replace")[:200]


# --------------------------------------------------------------------------- #
# Network helpers — thin, defensive wrappers. Each returns (result, error);
# a network failure never raises, it just comes back as an error string.
# --------------------------------------------------------------------------- #

def fetch_crtsh(domain: str, timeout: float = 10.0):
    """Query crt.sh for certificates covering *.domain. This never touches
    the target itself — crt.sh is a public, third-party log."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        entries = json.loads(raw.decode("utf-8", errors="replace"))
        return parse_crtsh_entries(entries), None
    except Exception as exc:  # network, timeout, bad JSON — all non-fatal
        return set(), f"crt.sh lookup failed: {exc}"


def resolve_host(host: str, timeout: float = 5.0):
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({info[4][0] for info in infos}), None
    except Exception as exc:
        return [], str(exc)
    finally:
        socket.setdefaulttimeout(old_timeout)


def probe_http(host: str, timeout: float = 8.0, user_agent: str = DEFAULT_USER_AGENT):
    """One polite request per scheme tried (https then http), first one
    that answers wins. Reads at most 8 KB of the body — enough for a
    <title>, not a download."""
    last_error = "no scheme attempted"
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        req = urllib.request.Request(url, headers={"User-Agent": user_agent})
        ctx = ssl.create_default_context() if scheme == "https" else None
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                body = resp.read(8192)
                return {
                    "scheme": scheme, "status": resp.status,
                    "server": resp.headers.get("Server"), "title": extract_title(body),
                }, None
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(8192)
            except Exception:
                body = b""
            return {
                "scheme": scheme, "status": exc.code,
                "server": exc.headers.get("Server") if exc.headers else None,
                "title": extract_title(body),
            }, None
        except Exception as exc:
            last_error = str(exc)
            continue
    return None, last_error


def discover_subdomains(domain: str, timeout: float = 60.0):
    """Prefer subfinder (many passive sources) if it's installed; fall
    back to this script's own crt.sh-only lookup otherwise or on failure.
    Returns (hosts, note) — note says which path was used, for the log."""
    path = shutil.which("subfinder")
    if path:
        try:
            proc = subprocess.run(
                [path, "-d", domain, "-silent"],
                capture_output=True, text=True, timeout=timeout,
            )
            hosts = {line.strip().lower() for line in proc.stdout.splitlines() if line.strip()}
            if hosts:
                return hosts, f"subfinder found {len(hosts)} host(s)"
            # subfinder ran but found nothing (unusual but not an error) —
            # still worth also trying crt.sh as a second opinion.
        except Exception as exc:
            print(f"[!] subfinder failed ({exc}), falling back to crt.sh", file=sys.stderr)

    hosts, crt_error = fetch_crtsh(domain)
    if crt_error:
        return hosts, crt_error
    note = f"crt.sh found {len(hosts)} host(s)" + ("" if path else " (subfinder not installed)")
    return hosts, note


def probe_batch_httpx(hosts: list, timeout: float = 45.0, user_agent: str = DEFAULT_USER_AGENT):
    """Probe many hosts in one call via httpx, if it's installed. Returns
    (dict[host -> probe_result], None) on success, or (None, reason) to
    tell the caller to fall back to probing hosts one at a time itself.
    An empty `hosts` list is treated as trivially successful (nothing to
    probe), not as a reason to fall back."""
    if not hosts:
        return {}, None
    path = shutil.which("httpx")
    if not path:
        return None, "httpx not installed"
    try:
        proc = subprocess.run(
            [path, "-silent", "-json", "-H", f"User-Agent: {user_agent}"],
            input="\n".join(hosts), capture_output=True, text=True, timeout=timeout,
        )
    except Exception as exc:
        return None, f"httpx failed ({exc})"

    results = {}
    for line in proc.stdout.splitlines():
        try:
            row = json.loads(line)
        except Exception:
            continue
        host = (row.get("input") or row.get("host") or "").strip().lower()
        if not host:
            continue
        results[host] = {
            "scheme": row.get("scheme"),
            "status": row.get("status_code"),
            "server": row.get("webserver"),
            "title": row.get("title"),
        }
    return results, None


# --------------------------------------------------------------------------- #
# Orchestration — this is what the tests below exercise with fake network
# functions, so the scope-gating and limits are verified without a live link.
# --------------------------------------------------------------------------- #

@dataclass
class HostReport:
    host: str
    scope_allowed: bool
    scope_reason: str
    resolved_ips: list
    resolve_error: Optional[str]
    http: Optional[dict]
    http_error: Optional[str]


def run_recon(scope_path: Path, scope: Scope, seed_domain: str, *, max_hosts: int,
              delay: float, user_agent: str,
              discover_fn=discover_subdomains, resolve_fn=resolve_host,
              batch_probe_fn=probe_batch_httpx, probe_fn=probe_http,
              sleep_fn=time.sleep, log=print):
    """Every network-touching step is injectable, so the whole pipeline —
    scope-gating included — can be tested without a live link or the
    external tools (see test_recon.py)."""
    log(f"[*] subdomain discovery for {seed_domain} ...")
    found, discover_note = discover_fn(seed_domain)
    log(f"[*] {discover_note}")

    candidates = sorted({seed_domain} | found)
    log(f"[*] {len(candidates)} candidate host(s) before scope filtering")

    reports: dict = {}
    to_resolve: list = []  # (host, scope_reason)

    # Pass 1 — scope-gate every candidate before anything else touches it.
    for host in candidates:
        verdict = check_scope(scope, host)
        log_check(scope_path, scope, verdict)
        if not verdict.allowed:
            reports[host] = HostReport(host, False, verdict.reason, [], None, None, None)
        else:
            to_resolve.append((host, verdict.reason))

    # Pass 2 — resolve only the allowed hosts, up to max_hosts.
    to_probe: list = []  # (host, scope_reason, ips)
    for host, reason in to_resolve:
        if len(to_probe) >= max_hosts:
            reports[host] = HostReport(host, True, reason, [], "max-hosts limit reached, not probed", None, None)
            continue
        ips, resolve_error = resolve_fn(host)
        if not ips:
            reports[host] = HostReport(host, True, reason, [], resolve_error, None, None)
            continue
        to_probe.append((host, reason, ips))

    # Pass 3 — one batch httpx call if available; otherwise probe one at a
    # time ourselves, with a delay between requests.
    if not to_probe:
        log("[*] no hosts to fingerprint")
        return [reports[h] for h in candidates]

    batch_results, batch_note = batch_probe_fn([h for h, _, _ in to_probe], user_agent=user_agent)
    if batch_results is not None:
        log(f"[*] HTTP fingerprinting {len(to_probe)} host(s) via httpx")
        for host, reason, ips in to_probe:
            http_result = batch_results.get(host)
            http_error = None if http_result else "no httpx result for this host"
            reports[host] = HostReport(host, True, reason, ips, None, http_result, http_error)
            log(f"    {host:<40} {','.join(ips):<18} {'alive' if http_result else 'no response'}")
    else:
        log(f"[*] {batch_note} — probing {len(to_probe)} host(s) one at a time instead")
        for host, reason, ips in to_probe:
            sleep_fn(delay)
            http_result, http_error = probe_fn(host, user_agent=user_agent)
            reports[host] = HostReport(host, True, reason, ips, None, http_result, http_error)
            log(f"    {host:<40} {','.join(ips):<18} {'alive' if http_result else 'no response'}")

    return [reports[h] for h in candidates]


def build_payload(scope: Scope, seed_domain: str, reports) -> dict:
    return {
        "program": scope.program,
        "seed_domain": seed_domain,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hosts": [asdict(r) for r in reports],
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Passive-first recon, gated by a scope_gate scope file.",
    )
    parser.add_argument("scope_file", type=Path)
    parser.add_argument("seed_domain")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--max-hosts", type=int, default=40)
    parser.add_argument("--delay", type=float, default=1.0, help="seconds between HTTP probes")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT)
    args = parser.parse_args(argv)

    if not args.scope_file.exists():
        print(f"scope file not found: {args.scope_file}", file=sys.stderr)
        return 2

    scope = Scope.load(args.scope_file)
    print(f"Program: {scope.program}")
    print("-" * 60)

    reports = run_recon(
        args.scope_file, scope, args.seed_domain,
        max_hosts=args.max_hosts, delay=args.delay, user_agent=args.user_agent,
    )

    allowed = [r for r in reports if r.scope_allowed]
    denied = [r for r in reports if not r.scope_allowed]
    alive = [r for r in reports if r.http]

    print("-" * 60)
    print(f"{len(reports)} candidate(s): {len(allowed)} in scope, "
          f"{len(denied)} out of scope (skipped), {len(alive)} responded over HTTP")

    out_path = args.out or Path(
        f"recon-{args.seed_domain}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    )
    out_path.write_text(
        json.dumps(build_payload(scope, args.seed_domain, reports), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"Full report written to {out_path}")
    print("Import it into scopedesk from a program's page to see it in the UI.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
