"""
Tests for recon.py's logic, using fake fetch/resolve/probe functions so the
whole pipeline is verified without a live network call (this sandbox has
none). Run: python3 test_recon.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from scope_gate import Scope, ScopeList
import recon


def test_parse_crtsh_entries():
    entries = [
        {"name_value": "app.example.com"},
        {"name_value": "*.example.com\nwildcard.example.com"},
        {"name_value": "  App.Example.com  "},   # case + whitespace
        {"name_value": "contains space.example.com x"},  # malformed, dropped
        {},  # missing key entirely
    ]
    hosts = recon.parse_crtsh_entries(entries)
    assert hosts == {"app.example.com", "example.com", "wildcard.example.com"}, hosts
    print("test_parse_crtsh_entries: OK")


def test_extract_title():
    assert recon.extract_title(b"<html><head><TITLE>  Hi   there </TITLE></head></html>") == "Hi there"
    assert recon.extract_title(b"<html>no title here</html>") is None
    assert recon.extract_title(b"") is None
    print("test_extract_title: OK")


def make_scope():
    return Scope(
        program="Test Program",
        in_scope=ScopeList(domains=["example.com", "*.example.com"], ip_ranges=["203.0.113.0/24"]),
        out_of_scope=ScopeList(domains=["staging.example.com"], ip_ranges=[]),
        notes="",
    )


def test_denied_hosts_are_never_resolved_or_probed(tmp_scope_path):
    scope = make_scope()
    calls = {"resolve": [], "probe": []}

    def fake_fetch(_domain):
        return {"app.example.com", "staging.example.com", "evil-unrelated.com"}, None

    def fake_resolve(host):
        calls["resolve"].append(host)
        return ["93.184.216.34"], None

    def fake_probe(host, user_agent=None):
        calls["probe"].append(host)
        return {"scheme": "https", "status": 200, "server": "nginx", "title": "Hi"}, None

    reports = recon.run_recon(
        tmp_scope_path, scope, "example.com",
        max_hosts=10, delay=0, user_agent="test-agent",
        discover_fn=fake_fetch, resolve_fn=fake_resolve, probe_fn=fake_probe,
        batch_probe_fn=lambda hosts, user_agent=None: (None, "no batch tool in test"),
        sleep_fn=lambda _s: None, log=lambda *_a, **_k: None,
    )

    by_host = {r.host: r for r in reports}
    # staging.example.com matches the wildcard AND is explicitly excluded -> must be denied
    assert by_host["staging.example.com"].scope_allowed is False
    # evil-unrelated.com isn't listed anywhere -> denied
    assert by_host["evil-unrelated.com"].scope_allowed is False
    # app.example.com matches the wildcard -> allowed; example.com (the seed) is listed in-scope too
    assert by_host["app.example.com"].scope_allowed is True
    assert by_host["example.com"].scope_allowed is True

    # the two denied hosts must never have reached resolve/probe
    assert "staging.example.com" not in calls["resolve"]
    assert "evil-unrelated.com" not in calls["resolve"]
    assert "staging.example.com" not in calls["probe"]
    assert "evil-unrelated.com" not in calls["probe"]
    # only the two allowed hosts were touched, nothing else
    assert sorted(calls["resolve"]) == ["app.example.com", "example.com"]
    assert sorted(calls["probe"]) == ["app.example.com", "example.com"]
    print("test_denied_hosts_are_never_resolved_or_probed: OK")


def test_max_hosts_limit(tmp_scope_path):
    scope = make_scope()
    # 5 distinct in-scope subdomains; the seed "example.com" is also a
    # candidate and is itself in-scope, so 6 candidates total.
    subs = {f"h{i}.example.com" for i in range(5)}
    calls = {"probe": 0}

    def fake_fetch(_domain):
        return subs, None

    def fake_resolve(host):
        return ["203.0.113.5"], None

    def fake_probe(host, user_agent=None):
        calls["probe"] += 1
        return {"scheme": "https", "status": 200, "server": None, "title": None}, None

    reports = recon.run_recon(
        tmp_scope_path, scope, "example.com",
        max_hosts=2, delay=0, user_agent="test-agent",
        discover_fn=fake_fetch, resolve_fn=fake_resolve, probe_fn=fake_probe,
        batch_probe_fn=lambda hosts, user_agent=None: (None, "no batch tool in test"),
        sleep_fn=lambda _s: None, log=lambda *_a, **_k: None,
    )
    assert calls["probe"] == 2, calls
    limited = [r for r in reports if r.resolve_error == "max-hosts limit reached, not probed"]
    assert len(limited) == 4, limited  # 6 in-scope candidates total, 2 probed, 4 limited
    print("test_max_hosts_limit: OK")


def test_resolve_failure_skips_probe(tmp_scope_path):
    scope = make_scope()
    probed = []

    def fake_fetch(_domain):
        return set(), "crt.sh unreachable (simulated)"

    def fake_resolve(host):
        return [], "simulated DNS failure"

    def fake_probe(host, user_agent=None):
        probed.append(host)
        return {"scheme": "https", "status": 200}, None

    reports = recon.run_recon(
        tmp_scope_path, scope, "example.com",
        max_hosts=10, delay=0, user_agent="test-agent",
        discover_fn=fake_fetch, resolve_fn=fake_resolve, probe_fn=fake_probe,
        batch_probe_fn=lambda hosts, user_agent=None: (None, "no batch tool in test"),
        sleep_fn=lambda _s: None, log=lambda *_a, **_k: None,
    )
    assert probed == []  # never reached, since resolve failed
    assert reports[0].host == "example.com"
    assert reports[0].resolve_error == "simulated DNS failure"
    print("test_resolve_failure_skips_probe: OK")


def test_build_payload_roundtrips_through_json(tmp_scope_path):
    scope = make_scope()

    def fake_fetch(_domain):
        return {"app.example.com"}, None

    def fake_resolve(host):
        return ["203.0.113.9"], None

    def fake_probe(host, user_agent=None):
        return {"scheme": "https", "status": 200, "server": "nginx", "title": "Hi"}, None

    reports = recon.run_recon(
        tmp_scope_path, scope, "example.com",
        max_hosts=10, delay=0, user_agent="test-agent",
        discover_fn=fake_fetch, resolve_fn=fake_resolve, probe_fn=fake_probe,
        batch_probe_fn=lambda hosts, user_agent=None: (None, "no batch tool in test"),
        sleep_fn=lambda _s: None, log=lambda *_a, **_k: None,
    )
    payload = recon.build_payload(scope, "example.com", reports)
    text = json.dumps(payload)  # must not raise
    back = json.loads(text)
    assert back["seed_domain"] == "example.com"
    assert any(h["host"] == "app.example.com" and h["http"]["title"] == "Hi" for h in back["hosts"])
    print("test_build_payload_roundtrips_through_json: OK")


def test_discover_subdomains_falls_back_when_subfinder_absent():
    # This sandbox genuinely has no subfinder installed and no network —
    # this calls the REAL function (no mocks) to prove the fallback path
    # degrades to "no hosts found, with a clear reason" rather than raising.
    hosts, note = recon.discover_subdomains("example.invalid")
    assert isinstance(hosts, set)
    assert isinstance(note, str) and note
    print(f"test_discover_subdomains_falls_back_when_subfinder_absent: OK ({note})")


def test_probe_batch_httpx_not_installed():
    # Real function, real shutil.which() — httpx genuinely isn't installed
    # here, so this must signal "fall back", not crash.
    result, reason = recon.probe_batch_httpx(["example.com"])
    assert result is None
    assert "not installed" in reason
    print("test_probe_batch_httpx_not_installed: OK")


def test_probe_batch_httpx_empty_list_short_circuits():
    # No hosts to probe is success (empty dict), not "unavailable" —
    # should return before even checking for the httpx binary.
    result, reason = recon.probe_batch_httpx([])
    assert result == {} and reason is None
    print("test_probe_batch_httpx_empty_list_short_circuits: OK")


def test_probe_batch_httpx_parses_jsonlines():
    """No real httpx binary here, so this patches shutil.which/subprocess.run
    by hand (no pytest dependency in this file) to simulate one being
    present, purely to prove the JSON-lines parser itself is correct."""
    fake_output = (
        '{"input": "app.example.com", "scheme": "https", "status_code": 200, '
        '"webserver": "nginx", "title": "Example App"}\n'
        '{"input": "down.example.com", "scheme": "https", "status_code": 0}\n'
    )

    class FakeProc:
        stdout = fake_output

    original_which, original_run = recon.shutil.which, recon.subprocess.run
    recon.shutil.which = lambda name: "/usr/bin/httpx"
    recon.subprocess.run = lambda *a, **k: FakeProc()
    try:
        result, reason = recon.probe_batch_httpx(["app.example.com", "down.example.com"])
    finally:
        recon.shutil.which = original_which
        recon.subprocess.run = original_run

    assert reason is None
    assert result["app.example.com"]["title"] == "Example App"
    assert result["app.example.com"]["server"] == "nginx"
    assert result["down.example.com"]["status"] == 0
    print("test_probe_batch_httpx_parses_jsonlines: OK")


def test_run_recon_prefers_batch_probe_over_per_host(tmp_scope_path):
    """When a batch prober is available, run_recon must use it exclusively
    and never fall back to calling probe_fn per host."""
    scope = make_scope()
    per_host_calls = []

    def fake_fetch(_domain):
        return {"app.example.com"}, "ok"

    def fake_resolve(host):
        return ["203.0.113.9"], None

    def fake_batch_probe(hosts, user_agent=None):
        return {h: {"scheme": "https", "status": 200, "server": None, "title": "batched"} for h in hosts}, None

    def fake_per_host_probe(host, user_agent=None):
        per_host_calls.append(host)   # must never be called in this test
        return {"scheme": "https", "status": 200, "server": None, "title": "per-host"}, None

    reports = recon.run_recon(
        tmp_scope_path, scope, "example.com",
        max_hosts=10, delay=0, user_agent="test-agent",
        discover_fn=fake_fetch, resolve_fn=fake_resolve,
        batch_probe_fn=fake_batch_probe, probe_fn=fake_per_host_probe,
        sleep_fn=lambda _s: None, log=lambda *_a, **_k: None,
    )
    assert per_host_calls == [], "per-host probe_fn should not run when batch_probe_fn succeeds"
    by_host = {r.host: r for r in reports}
    assert by_host["app.example.com"].http["title"] == "batched"
    print("test_run_recon_prefers_batch_probe_over_per_host: OK")


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        scope_path = Path(d) / "scope.json"
        scope_path.write_text("{}", encoding="utf-8")  # only its path is used, as the log location

        test_parse_crtsh_entries()
        test_extract_title()
        test_denied_hosts_are_never_resolved_or_probed(scope_path)
        test_max_hosts_limit(scope_path)
        test_resolve_failure_skips_probe(scope_path)
        test_build_payload_roundtrips_through_json(scope_path)
        test_discover_subdomains_falls_back_when_subfinder_absent()
        test_probe_batch_httpx_not_installed()
        test_probe_batch_httpx_empty_list_short_circuits()
        test_probe_batch_httpx_parses_jsonlines()
        test_run_recon_prefers_batch_probe_over_per_host(scope_path)

        log_path = scope_path.with_name("scope_gate.log")
        n_lines = len(log_path.read_text().splitlines()) if log_path.exists() else 0
        print(f"\nscope_gate.log received {n_lines} entries during these tests (shared audit trail)")
        print("\nALL TESTS PASSED")
