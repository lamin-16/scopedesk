<!--
  scopedesk README
  Artwork: assets/hero-banner.svg, assets/divider.svg
  Palette: teal #4FD1C5 | near-black #0F1115/#171A20 | danger #E5534B — the
  exact tokens used in templates/base.html, so the pictures match the app.
-->

<div align="center">

<img src="assets/hero-banner.svg" alt="scopedesk: candidate hosts flow through a scope checkpoint. Only hosts inside a program's written scope pass through as ALLOWED; everything else is DENIED before it is ever touched." width="100%">

<br>

<img alt="Python 3.9+" src="https://img.shields.io/badge/Python-3.9%2B-4FD1C5?style=for-the-badge&logo=python&logoColor=4FD1C5&labelColor=0F1115">
<img alt="Flask" src="https://img.shields.io/badge/Web_UI-Flask-4FD1C5?style=for-the-badge&logo=flask&logoColor=4FD1C5&labelColor=0F1115">
<img alt="Storage: SQLite" src="https://img.shields.io/badge/Storage-SQLite-4FD1C5?style=for-the-badge&logo=sqlite&logoColor=4FD1C5&labelColor=0F1115">
<img alt="Runs on Termux, Linux, macOS, Windows" src="https://img.shields.io/badge/Runs_on-Termux_%7C_Linux_%7C_macOS_%7C_Windows-8992A3?style=for-the-badge&labelColor=0F1115">
<img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-4FD1C5?style=for-the-badge&labelColor=0F1115">
<img alt="No autonomous exploitation" src="https://img.shields.io/badge/Exploitation-never automatic-E5534B?style=for-the-badge&labelColor=0F1115">

<br><br>

**Scope, recon, and findings for your own authorized bug-bounty work.**
**Every target is checked before it is touched. Nothing here acts without you.**

[Overview](#overview) · [Architecture](#architecture) · [Quick start](#quick-start) · [scope_gate.py](#scope_gatepy--the-scope-check) · [recon.py](#reconpy--passive-first-recon) · [scopedesk (app.py)](#scopedesk-apppy--the-web-ui) · [Testing](#testing) · [What this does not do](#what-this-deliberately-does-not-do) · [Roadmap](#roadmap) · [License](#license)

</div>

<img src="assets/divider.svg" alt="" width="100%">

## Overview

scopedesk is one small, self-hosted toolkit for one job: helping you keep your own bug-bounty testing inside the scope a program actually published, while you discover hosts and track what you find. It is three pieces in one folder, built to be read end to end in an afternoon — not a platform, not an agent, not a framework.

| Piece | What it is | What it does |
| --- | --- | --- |
| [`scope_gate.py`](#scope_gatepy--the-scope-check) | Standalone CLI + importable module | Decides ALLOWED / DENIED for one target against a program's written scope. No network calls at all. |
| [`recon.py`](#reconpy--passive-first-recon) | Standalone CLI | Discovers candidate hosts, checks **every one** against `scope_gate` first, then resolves and fingerprints only the ones that pass. |
| [`app.py`](#scopedesk-apppy--the-web-ui) (**scopedesk**) | Flask + SQLite web app | Tracks programs, their scope, imported recon results, and the findings you record yourself. |

The three share one rule, enforced in code, not just in this paragraph: **a host is checked against scope before anything else is allowed to touch it.** `recon.py` imports the exact scope-matching logic from `scope_gate.py` rather than re-implementing it, so there is exactly one place that decision is made.

<img src="assets/divider.svg" alt="" width="100%">

## Architecture

```mermaid
%%{init: {"theme":"base","themeVariables":{"background":"#0F1115","primaryColor":"#171A20","primaryTextColor":"#E6E9EF","primaryBorderColor":"#4FD1C5","lineColor":"#8992A3","secondaryColor":"#0F1115","tertiaryColor":"#0F1115","clusterBkg":"#0F1115","clusterBorder":"#4FD1C5","textColor":"#8992A3","edgeLabelBackground":"#0F1115","fontFamily":"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"},"flowchart":{"curve":"basis","nodeSpacing":34,"rankSpacing":46,"padding":14}}}%%
flowchart LR
  operator["You (operator)"]
  subgraph recon["recon.py — offline CLI"]
    direction TB
    discover["Discover<br/>subfinder or crt.sh"] --> gate1{"scope_gate<br/>check_scope()"}
    gate1 -->|ALLOWED| resolve["Resolve DNS"]
    gate1 -->|DENIED| skip["Skipped, logged"]
    resolve --> probe["Fingerprint<br/>httpx or built-in"]
  end
  report[("report.json")]
  subgraph app["app.py — scopedesk (Flask + SQLite)"]
    direction TB
    programs["Programs & scope"]
    targets["Recon targets"]
    findings["Findings"]
  end
  future["Active-test tool<br/>not built yet —<br/>approval per target"]

  operator -->|writes scope| programs
  operator -->|runs| recon
  probe --> report
  skip --> report
  report -->|Import recon report| targets
  operator -->|records| findings
  operator -.->|future, explicit approval each time| future

  classDef core fill:#171A20,stroke:#4FD1C5,stroke-width:1.5px,color:#E6E9EF;
  classDef deny fill:#2A1513,stroke:#E5534B,stroke-width:1.5px,color:#E5534B;
  classDef futureStyle fill:#171A20,stroke:#8992A3,stroke-width:1.5px,color:#8992A3,stroke-dasharray:4 3;
  class discover,resolve,probe,programs,targets,findings core;
  class skip deny;
  class future futureStyle;
  style recon fill:#0F1115,stroke:#4FD1C5,stroke-width:2px,color:#4FD1C5;
  style app fill:#0F1115,stroke:#4FD1C5,stroke-width:2px,color:#4FD1C5;
```

The dashed box is **not implemented** — see [Roadmap](#roadmap). It is drawn here so the diagram stays honest about where this project is headed, not because the box does anything today.

### Repository layout

| Path | Purpose |
| --- | --- |
| `scope_gate.py` | Scope-matching logic + CLI. Zero dependencies beyond the Python standard library. |
| `recon.py` | Passive-first recon CLI. Imports `scope_gate.py`. Standard library only, even though it *prefers* `subfinder`/`httpx` when installed. |
| `test_recon.py` | Tests for `recon.py`'s logic, using fake network functions — no live network needed to run them. |
| `app.py` | Flask application and routes for scopedesk. |
| `schema.sql` | SQLite schema, applied automatically on every startup. |
| `templates/` | The six pages: dashboard, new program, program detail, new finding, recon import. |
| `scope.example.json` | A filled-in example scope file — copy it, then edit it. |
| `requirements.txt` | One dependency: Flask. |
| `assets/` | This README's artwork. |
| `LICENSE` | MIT. |

<img src="assets/divider.svg" alt="" width="100%">

## Quick start

Requirements: Python 3.9+ (Termux, Linux, macOS, and Windows all work; commands below assume a Unix-style shell).

```bash
pip install -r requirements.txt

# 1) describe a program's scope once (see the JSON shape below)
cp scope.example.json myprogram.json
$EDITOR myprogram.json

# 2) check a target by hand, any time
python3 scope_gate.py myprogram.json app.example.com

# 3) discover and fingerprint hosts, gated on the same scope file
python3 recon.py myprogram.json example.com --out report.json

# 4) run the web UI and import that report from a program's page
python3 app.py
# open http://127.0.0.1:5000 — it only listens on localhost
```

First run of `app.py` creates `platform.db` (SQLite) next to it. Back that file up if you want to keep your programs and findings.

<img src="assets/divider.svg" alt="" width="100%">

## `scope_gate.py` — the scope check

A scope file is plain JSON:

```json
{
  "program": "Example Corp – Bug Bounty",
  "in_scope": {
    "domains": ["example.com", "*.example.com"],
    "ip_ranges": ["203.0.113.0/24"]
  },
  "out_of_scope": {
    "domains": ["staging.example.com"],
    "ip_ranges": []
  },
  "notes": "Rate limits, excluded vulnerability classes, program URL…"
}
```

Rules, enforced the same way everywhere this file is read:

- A target not listed anywhere is **DENIED** by default — never allowed by omission.
- An **exclusion always wins** over an inclusion, even for a target that also matches a wildcard or CIDR range.
- `*.example.com` matches any subdomain; `example.com` matches only that exact host (list both if you mean both).
- IP ranges are plain CIDR (`203.0.113.0/24`) or a bare IP.
- A target may be a bare host, a full URL, or an IP — `scope_gate` normalizes it first.

```bash
python3 scope_gate.py myprogram.json app.example.com staging.example.com 8.8.8.8
```

Every check — from the CLI, from `recon.py`, or from the web UI — is appended as one line to `scope_gate.log` next to the scope file: a single, shared audit trail of what was checked, when, and why.

<img src="assets/divider.svg" alt="" width="100%">

## `recon.py` — passive-first recon

```bash
python3 recon.py myprogram.json example.com --out report.json [--max-hosts 40] [--delay 1.0]
```

Pipeline, in order:

1. **Discover** candidate subdomains. Uses [`subfinder`](https://github.com/projectdiscovery/subfinder) if it's on `PATH` (many passive sources); falls back to this script's own certificate-transparency lookup (crt.sh) otherwise. Either way, this step never sends the target itself anything.
2. **Scope-check every single candidate** — the seed domain and everything discovered — before step 3 or 4 ever runs. A denied host is logged and skipped; it is never resolved or probed.
3. **Resolve** each allowed host over DNS (standard library, no external tool needed).
4. **Fingerprint** each one that resolves, over HTTP(S). Uses [`httpx`](https://github.com/projectdiscovery/httpx) in one batch call if installed (status, server header, title); otherwise sends one plain request per host itself, `--delay` seconds apart.

No fuzzing, no wordlist brute-forcing, no vulnerability templates or payloads, no retries beyond one attempt per host, and a `--max-hosts` cap so a large scope can't turn into an unbounded crawl by accident. The default User-Agent (`scopedesk-recon/1.0`) identifies the traffic plainly — several programs ask for exactly that, to tell authorized testers apart from everything else in their logs.

Installing the real tools is a plain `go install`, nothing scopedesk-specific:

```bash
pkg install golang   # Termux; use your platform's package manager elsewhere
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

`recon.py` picks them up automatically — no flag, no config.

<img src="assets/divider.svg" alt="" width="100%">

## scopedesk (`app.py`) — the web UI

| Page | What you do there |
| --- | --- |
| Dashboard | See every program, with its scope-entry and finding counts. |
| New program | Paste a program's published scope: domains, IP ranges, in and out, one pattern per line. |
| Program detail | See the scope summary; check a target live (same logic as the CLI); browse recent checks and imported recon targets. |
| Import recon report | Bring in the JSON `recon.py` wrote. This page only reads a file — it never runs recon itself or touches the network. |
| New finding | Record something you found yourself: target, title, severity, status, repro steps. |

`app.py` makes **no outbound network request of any kind.** It manages data (SQLite) and re-uses `scope_gate`'s own decision logic for the live "check a target" box — it does not re-implement it, so the web UI and the CLI can never quietly disagree.

<img src="assets/divider.svg" alt="" width="100%">

## Testing

```bash
python3 test_recon.py
```

No live network is needed — the pipeline's own network-touching steps (discovery, DNS, HTTP) are injectable, so the tests exercise the real orchestration logic against fake responses. What's actually asserted:

- A host matching an **exclusion** is never resolved or fingerprinted, even when it also matches a wildcard inclusion.
- `--max-hosts` is enforced — once reached, the remaining hosts are marked and skipped, not silently probed.
- A host that fails to resolve is never fingerprinted.
- When a batch prober (`httpx`) is available, it is used **exclusively** — the per-host fallback path is proven not to run at all in that case.
- The JSON report round-trips through `json.dumps`/`json.loads` cleanly.
- `discover_subdomains` and `probe_batch_httpx` degrade to a clear, named reason — not a crash — when `subfinder`/`httpx` aren't installed.

`scope_gate.py` and `app.py`'s routes were exercised directly (CLI runs, and a Flask test-client pass through program creation, scope checks, recon import, and finding creation) while building this; `test_recon.py` is the part that's checked into the repo so it keeps passing as the project changes.

<img src="assets/divider.svg" alt="" width="100%">

## What this deliberately does not do

- **No code path here decides to exploit anything.** Discovery and fingerprinting (subfinder, crt.sh, DNS, httpx, one plain HTTP request) are read-only by construction — there is no fuzzing, no payload, no form submission, no brute-forcing, anywhere in this repository.
- **No autonomous, unsupervised pipeline.** `recon.py` is a tool you run, by hand, against a scope file you wrote. It does not chain into anything else on its own.
- **Scope is checked before anything else runs**, not advised as a guideline — a denied host never reaches the resolve or fingerprint step, in the code, not just in this README.

If that's not the right fit for what you need, this isn't the right repo to adapt for it.

<img src="assets/divider.svg" alt="" width="100%">

## Roadmap

Scope management, passive recon, and manual findings tracking are done. The next layer, not yet built, is a **single, specific active-testing tool** — for one vulnerability class at a time — that requires explicit, per-target approval before it runs, rather than deciding on its own what to test and where. It would be an additional, separate piece on top of what's here, not a change to how `scope_gate.py`, `recon.py`, or `app.py` behave today.

## Contributing

Issues and pull requests are welcome. Keep changes small and focused, and run `python3 test_recon.py` before opening one.

## License

MIT — see [LICENSE](LICENSE). Pinned external tools this project can call out to (`subfinder`, `httpx`) are separate projects under their own licenses; neither is bundled here, both are optional.

<div align="center">

<img src="assets/divider.svg" alt="" width="100%">

**scopedesk** — check first. Always.

</div>
