#!/usr/bin/env python3
"""
Bug-bounty operations platform — a small, self-hosted Flask app to track
programs, their scope, and your findings.

What this app does:
  - Lets you define a program's in-scope / out-of-scope domains and IP
    ranges (the same shape as scope_gate.py's scope.example.json).
  - Lets you check a target against that scope from the browser, using the
    exact same matching logic as the scope_gate.py CLI tool (imported, not
    re-implemented), and logs every check.
  - Lets you record findings you make yourself.

What this app deliberately does NOT do: it makes no outbound network
request of any kind, and it has no code path that scans, fuzzes, or
exploits anything. It is a record-keeping and scope-decision tool only.
Anything that actually touches a target is a separate tool you run
yourself, gated on this app's ALLOWED verdict.

Run it:
    pip install flask
    python3 app.py
    # then open http://127.0.0.1:5000 in a browser (Termux: open it in
    # Chrome/Firefox on the same device; it only listens on localhost)
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, g, redirect, render_template, request, url_for

from scope_gate import Scope, ScopeList, check_scope

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "platform.db"
SCHEMA_PATH = BASE_DIR / "schema.sql"

app = Flask(__name__)


# --------------------------------------------------------------------------- #
# Database helpers
# --------------------------------------------------------------------------- #

def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_scope(db: sqlite3.Connection, program_id: int) -> Scope:
    """Build a scope_gate.Scope from this program's stored scope entries."""
    program = db.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    rows = db.execute(
        "SELECT kind, list_type, pattern FROM scope_entries WHERE program_id = ?",
        (program_id,),
    ).fetchall()

    in_domains, in_ips, out_domains, out_ips = [], [], [], []
    for row in rows:
        bucket = {
            ("domain", "in_scope"): in_domains,
            ("ip_range", "in_scope"): in_ips,
            ("domain", "out_of_scope"): out_domains,
            ("ip_range", "out_of_scope"): out_ips,
        }[(row["kind"], row["list_type"])]
        bucket.append(row["pattern"])

    return Scope(
        program=program["name"],
        in_scope=ScopeList(domains=in_domains, ip_ranges=in_ips),
        out_of_scope=ScopeList(domains=out_domains, ip_ranges=out_ips),
        notes=program["notes"],
    )


def _split_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #

@app.route("/")
def dashboard():
    db = get_db()
    programs = db.execute(
        """
        SELECT p.*,
               (SELECT COUNT(*) FROM scope_entries e WHERE e.program_id = p.id) AS scope_count,
               (SELECT COUNT(*) FROM findings f WHERE f.program_id = p.id) AS finding_count
        FROM programs p
        ORDER BY p.created_at DESC
        """
    ).fetchall()
    return render_template("dashboard.html", programs=programs)


@app.route("/programs/new", methods=["GET", "POST"])
def program_new():
    if request.method == "POST":
        db = get_db()
        cur = db.execute(
            "INSERT INTO programs (name, notes, created_at) VALUES (?, ?, ?)",
            (request.form["name"].strip(), request.form.get("notes", "").strip(), now_iso()),
        )
        program_id = cur.lastrowid

        entries = [
            ("domain", "in_scope", request.form.get("in_domains", "")),
            ("ip_range", "in_scope", request.form.get("in_ips", "")),
            ("domain", "out_of_scope", request.form.get("out_domains", "")),
            ("ip_range", "out_of_scope", request.form.get("out_ips", "")),
        ]
        for kind, list_type, blob in entries:
            for pattern in _split_lines(blob):
                db.execute(
                    "INSERT INTO scope_entries (program_id, kind, list_type, pattern) VALUES (?, ?, ?, ?)",
                    (program_id, kind, list_type, pattern),
                )
        db.commit()
        return redirect(url_for("program_detail", program_id=program_id))

    return render_template("program_new.html")


@app.route("/programs/<int:program_id>")
def program_detail(program_id: int):
    db = get_db()
    program = db.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if program is None:
        return "Program not found.", 404

    scope = load_scope(db, program_id)
    findings = db.execute(
        "SELECT * FROM findings WHERE program_id = ? ORDER BY created_at DESC", (program_id,)
    ).fetchall()
    recent_checks = db.execute(
        "SELECT * FROM scope_checks WHERE program_id = ? ORDER BY checked_at DESC LIMIT 20",
        (program_id,),
    ).fetchall()
    recon_targets = db.execute(
        "SELECT * FROM recon_targets WHERE program_id = ? ORDER BY imported_at DESC, host ASC",
        (program_id,),
    ).fetchall()

    return render_template(
        "program_detail.html",
        program=program,
        scope=scope,
        findings=findings,
        recent_checks=recent_checks,
        recon_targets=recon_targets,
        last_result=None,
    )


@app.route("/programs/<int:program_id>/check", methods=["POST"])
def program_check(program_id: int):
    db = get_db()
    program = db.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if program is None:
        return "Program not found.", 404

    target = request.form.get("target", "").strip()
    scope = load_scope(db, program_id)
    result = None
    if target:
        result = check_scope(scope, target)
        db.execute(
            """INSERT INTO scope_checks (program_id, target, host, allowed, reason, checked_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (program_id, result.target, result.host, int(result.allowed), result.reason, now_iso()),
        )
        db.commit()

    findings = db.execute(
        "SELECT * FROM findings WHERE program_id = ? ORDER BY created_at DESC", (program_id,)
    ).fetchall()
    recent_checks = db.execute(
        "SELECT * FROM scope_checks WHERE program_id = ? ORDER BY checked_at DESC LIMIT 20",
        (program_id,),
    ).fetchall()
    recon_targets = db.execute(
        "SELECT * FROM recon_targets WHERE program_id = ? ORDER BY imported_at DESC, host ASC",
        (program_id,),
    ).fetchall()

    return render_template(
        "program_detail.html",
        program=program,
        scope=scope,
        findings=findings,
        recent_checks=recent_checks,
        recon_targets=recon_targets,
        last_result=result,
    )


@app.route("/programs/<int:program_id>/recon/import", methods=["GET", "POST"])
def recon_import(program_id: int):
    """Import a recon.py JSON report. This route never runs recon.py and
    never makes a network request itself — it only reads a file you
    already generated and stores the rows it contains."""
    db = get_db()
    program = db.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if program is None:
        return "Program not found.", 404

    if request.method == "POST":
        uploaded = request.files.get("report")
        pasted = request.form.get("pasted", "").strip()
        raw = None
        if uploaded and uploaded.filename:
            raw = uploaded.read()
        elif pasted:
            raw = pasted.encode("utf-8")

        if not raw:
            return render_template("recon_import.html", program=program,
                                    error="Choose a report file or paste its JSON content.")
        try:
            data = json.loads(raw.decode("utf-8"))
            hosts = data["hosts"]
        except Exception as exc:
            return render_template("recon_import.html", program=program,
                                    error=f"Could not read that as a recon.py report: {exc}")

        imported_at = now_iso()
        for h in hosts:
            http = h.get("http") or {}
            db.execute(
                """INSERT INTO recon_targets
                   (program_id, host, scope_allowed, scope_reason, resolved_ips,
                    http_status, http_server, http_title, imported_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    program_id, h.get("host", ""), int(bool(h.get("scope_allowed"))),
                    h.get("scope_reason", ""), ", ".join(h.get("resolved_ips") or []),
                    http.get("status"), http.get("server"), http.get("title"),
                    imported_at,
                ),
            )
        db.commit()
        return redirect(url_for("program_detail", program_id=program_id))

    return render_template("recon_import.html", program=program, error=None)


@app.route("/programs/<int:program_id>/findings/new", methods=["GET", "POST"])
def finding_new(program_id: int):
    db = get_db()
    program = db.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if program is None:
        return "Program not found.", 404

    if request.method == "POST":
        db.execute(
            """INSERT INTO findings (program_id, target, title, severity, status, description, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                program_id,
                request.form["target"].strip(),
                request.form["title"].strip(),
                request.form.get("severity", "info"),
                request.form.get("status", "open"),
                request.form.get("description", "").strip(),
                now_iso(),
            ),
        )
        db.commit()
        return redirect(url_for("program_detail", program_id=program_id))

    return render_template("finding_new.html", program=program)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
