#!/usr/bin/env python3
"""
scope_gate.py — bug-bounty scope gate.

Checks a target against ONE program's written scope before you touch it.
This tool makes no network requests and runs no scans or exploits. It only
answers one question: is this target covered by the scope file, yes or no.

Fail-safe by design:
  - A target not explicitly listed is DENIED, never allowed by default.
  - An explicit exclusion always wins, even over a matching in-scope entry.

Usage:
    python3 scope_gate.py SCOPE_FILE TARGET [TARGET ...]
    python3 scope_gate.py myprogram.json app.example.com 203.0.113.42

Exit code: 0 only if every target given is ALLOWED, 1 otherwise — so you
can chain it in front of anything else:
    python3 scope_gate.py myprogram.json "$T" && python3 recon.py "$T"

Every check (target, verdict, reason, time) is appended as one JSON line to
scope_gate.log next to the scope file — a record of what you checked and
when, which a program may ask you for later.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


@dataclass
class ScopeList:
    domains: list = field(default_factory=list)    # "example.com" or "*.example.com"
    ip_ranges: list = field(default_factory=list)  # "203.0.113.0/24" or a bare IP


@dataclass
class Scope:
    program: str
    in_scope: ScopeList
    out_of_scope: ScopeList
    notes: str = ""

    @classmethod
    def load(cls, path: Path) -> "Scope":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            program=data.get("program", "(unnamed program)"),
            in_scope=ScopeList(**data.get("in_scope", {})),
            out_of_scope=ScopeList(**data.get("out_of_scope", {})),
            notes=data.get("notes", ""),
        )


def normalize_target(raw: str) -> str:
    """Turn a URL, bare host, or IP into a matchable host/IP string."""
    raw = raw.strip()
    if "://" in raw:
        raw = urlsplit(raw).netloc or raw
    raw = raw.split("@")[-1]   # drop userinfo, in case a full URL was pasted
    raw = raw.split(":")[0]    # drop a port
    return raw.strip().strip(".").lower()


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _domain_matches(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower().strip(".")
    if pattern.startswith("*."):
        bare = pattern[2:]        # "example.com"
        suffix = pattern[1:]      # ".example.com"
        return host == bare or host.endswith(suffix)
    return host == pattern


def _ip_matches(host: str, pattern: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    try:
        network = ipaddress.ip_network(pattern.strip(), strict=False)
    except ValueError:
        return False
    return ip in network


def _list_matches(host: str, scope_list: ScopeList):
    """Return the pattern that matched, or None."""
    if _is_ip(host):
        for pattern in scope_list.ip_ranges:
            if _ip_matches(host, pattern):
                return pattern
        return None
    for pattern in scope_list.domains:
        if _domain_matches(host, pattern):
            return pattern
    return None


@dataclass
class Verdict:
    target: str
    host: str
    allowed: bool
    reason: str
    matched_pattern: object = None


def check_scope(scope: Scope, target: str) -> Verdict:
    host = normalize_target(target)

    excluded_by = _list_matches(host, scope.out_of_scope)
    if excluded_by:
        return Verdict(target, host, False,
                        f"matches an explicit exclusion ({excluded_by!r})", excluded_by)

    included_by = _list_matches(host, scope.in_scope)
    if included_by:
        return Verdict(target, host, True,
                        f"matches in-scope entry ({included_by!r})", included_by)

    return Verdict(target, host, False,
                    "not listed anywhere in this scope file — treat as out of scope", None)


def log_check(scope_path: Path, scope: Scope, verdict: Verdict) -> None:
    log_path = scope_path.with_name("scope_gate.log")
    line = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "program": scope.program,
        "target": verdict.target,
        "host": verdict.host,
        "allowed": verdict.allowed,
        "reason": verdict.reason,
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, ensure_ascii=False) + "\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Check targets against a bug-bounty scope file before testing them."
    )
    parser.add_argument("scope_file", type=Path, help="JSON scope file (see scope.example.json)")
    parser.add_argument("targets", nargs="+", help="Domain, URL, or IP to check")
    parser.add_argument("--quiet", action="store_true", help="Print only ALLOWED/DENIED per target")
    args = parser.parse_args(argv)

    if not args.scope_file.exists():
        print(f"scope file not found: {args.scope_file}", file=sys.stderr)
        return 2

    scope = Scope.load(args.scope_file)
    all_allowed = True

    if not args.quiet:
        print(f"Program: {scope.program}")
        if scope.notes:
            print(f"Notes:   {scope.notes}")
        print("-" * 60)

    for raw_target in args.targets:
        verdict = check_scope(scope, raw_target)
        log_check(args.scope_file, scope, verdict)
        tag = "ALLOWED" if verdict.allowed else "DENIED "
        if args.quiet:
            print(f"{tag}  {verdict.target}")
        else:
            print(f"{tag}  {verdict.target}  (host: {verdict.host})")
            print(f"        -> {verdict.reason}")
        if not verdict.allowed:
            all_allowed = False

    return 0 if all_allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
