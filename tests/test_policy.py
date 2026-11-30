"""safescope.toml acceptances and --baseline comparisons (issue #8)."""

from __future__ import annotations

import http.server
import json
import sys
import threading
from datetime import date
from pathlib import Path

import pytest

from safescope.cli import main
from safescope.models import Finding, ScanResult, Severity, Status
from safescope.policy import (
    BASELINE_REASON,
    PolicyError,
    apply_baseline,
    apply_policy,
    load_baseline,
    parse_policy,
)
from safescope.reporters.console import render_console
from safescope.reporters.html import render_html
from safescope.reporters.markdown import render_markdown
from safescope.reporters.sarif import render_sarif

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))
from vulnerable_demo_server import make_handler  # noqa: E402

# The insecure demo server's worst issues are all "medium".
MEDIUM_IDS = [
    "headers.csp.unsafe",
    "headers.framing.missing",
    "cookies.PHPSESSID.flags",
    "cookies.tracking.flags",
    "disclosure.cors.wildcard_credentials",
]


def finding(fid: str, status: Status = Status.FAIL, severity: Severity = Severity.MEDIUM) -> Finding:
    return Finding(id=fid, check_id=fid.split(".")[0], title=fid, status=status, severity=severity)


def result(*findings: Finding, target: str = "https://example.com/") -> ScanResult:
    return ScanResult(target=target, final_url=target, started_at="", duration_seconds=0.0, findings=list(findings))


# --- parsing safescope.toml ------------------------------------------------------------------


def test_parse_short_and_table_forms():
    policy = parse_policy(
        """
        [accept]
        "headers.csp.missing" = "Tracked in JIRA-123"
        "cookies.PHPSESSID.flags" = { reason = "legacy admin panel", expires = 2027-03-01 }
        """
    )
    assert policy.accept["headers.csp.missing"].reason == "Tracked in JIRA-123"
    assert policy.accept["headers.csp.missing"].expires is None
    assert policy.accept["cookies.PHPSESSID.flags"].expires == date(2027, 3, 1)


def test_empty_config_is_valid():
    assert parse_policy("").accept == {}


@pytest.mark.parametrize(
    "text, message",
    [
        ("[accept\n", "not valid TOML"),
        ("[ignore]\n", "unknown section"),
        ('accept = "x"\n', "must be a table"),
        ('[accept]\n"CSP" = "why"\n', "is not a finding id"),
        ('[accept]\n"headers.csp.missing" = "  "\n', "needs a reason"),
        ('[accept]\n"headers.csp.missing" = 3\n', "must be a reason"),
        ('[accept]\n"headers.csp.missing" = { reason = "x", until = 2027-01-01 }\n', "unknown key"),
        ('[accept]\n"headers.csp.missing" = { reason = "x", expires = "2027-01-01" }\n', "must be a date"),
        ('[accept]\n"headers.csp.missing" = { reason = "x", expires = 2027-01-01T10:00:00 }\n', "must be a date"),
        ('[accept]\n"headers.csp.missing" = { reason = 5 }\n', "must be text"),
    ],
)
def test_invalid_configs_explain_themselves(text, message):
    with pytest.raises(PolicyError, match=message):
        parse_policy(text, "safescope.toml")


# --- applying acceptances --------------------------------------------------------------------


def test_accepted_problem_is_marked_but_still_counted_in_the_score():
    res = result(finding("headers.csp.missing"), finding("headers.nosniff.missing", severity=Severity.LOW))
    res.score, res.grade = 70, "C"
    warnings = apply_policy(res, parse_policy('[accept]\n"headers.csp.missing" = "JIRA-123"\n'))
    assert warnings == []
    assert res.findings[0].accepted == "JIRA-123"
    assert res.findings[1].accepted == ""
    assert (res.score, res.grade) == (70, "C")
    assert res.counts()["medium"] == 1  # still shown as an issue
    assert res.max_severity() == Severity.MEDIUM
    assert res.gating_severity() == Severity.LOW
    assert res.metadata["accepted"] == ["headers.csp.missing"]


def test_expired_acceptance_lapses_with_a_warning():
    policy = parse_policy('[accept]\n"headers.csp.missing" = { reason = "x", expires = 2026-01-31 }\n')
    still_valid = result(finding("headers.csp.missing"))
    assert apply_policy(still_valid, policy, today=date(2026, 1, 31)) == []
    assert still_valid.findings[0].accepted == "x"

    lapsed = result(finding("headers.csp.missing"))
    warnings = apply_policy(lapsed, policy, today=date(2026, 2, 1))
    assert lapsed.findings[0].accepted == ""
    assert "expired on 2026-01-31" in warnings[0]
    assert lapsed.metadata["expired_acceptances"] == ["headers.csp.missing"]


def test_passing_findings_are_never_marked_accepted():
    res = result(finding("headers.csp.present", status=Status.PASS, severity=Severity.INFO))
    apply_policy(res, parse_policy('[accept]\n"headers.csp.present" = "x"\n'))
    assert res.findings[0].accepted == ""


# --- baseline --------------------------------------------------------------------------------


def test_baseline_accepts_unchanged_and_flags_new_or_worse():
    old = result(finding("headers.csp.missing"), finding("cookies.sid.flags", severity=Severity.LOW))
    new = result(
        finding("headers.csp.missing"),  # unchanged
        finding("cookies.sid.flags", severity=Severity.MEDIUM),  # got worse
        finding("disclosure.versions", severity=Severity.LOW),  # new
    )
    apply_baseline(new, [old])
    assert [f.accepted for f in new.findings] == [BASELINE_REASON, "", ""]
    assert new.metadata["baseline"] == {"matched": True, "new_or_worse": 2}


def test_baseline_for_another_target_treats_everything_as_new():
    new = result(finding("headers.csp.missing"))
    apply_baseline(new, [result(finding("headers.csp.missing"), target="https://other.example/")])
    assert new.findings[0].accepted == ""
    assert new.metadata["baseline"] == {"matched": False, "new_or_worse": 1}


def test_baseline_matches_targets_without_trailing_slash_or_case():
    new = result(finding("headers.csp.missing"), target="https://Example.com")
    apply_baseline(new, [result(finding("headers.csp.missing"), target="https://example.com/")])
    assert new.findings[0].accepted == BASELINE_REASON


@pytest.mark.parametrize(
    "content, message",
    [("{not json", "is not JSON"), ('{"hello": 1}', "not a SafeScope JSON report")],
)
def test_bad_baseline_files(tmp_path, content, message):
    path = tmp_path / "old.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyError, match=message):
        load_baseline(path)


def test_missing_baseline_file(tmp_path):
    with pytest.raises(PolicyError, match="cannot read baseline"):
        load_baseline(tmp_path / "nope.json")


# --- reporters -------------------------------------------------------------------------------


def test_reporters_show_acceptance():
    res = result(finding("headers.csp.missing"))
    apply_policy(res, parse_policy('[accept]\n"headers.csp.missing" = "JIRA-123 <b>"\n'))

    console = render_console(res, color=False)
    assert "[accepted]" in console and "accepted: JIRA-123" in console
    assert "1 accepted" in console
    assert "accepted: JIRA-123" in render_markdown(res)
    html = render_html(res)
    assert "JIRA-123 &lt;b&gt;" in html
    assert "JIRA-123 <b>" not in html  # the reason is escaped, never rendered as markup
    sarif = json.loads(render_sarif(res))
    assert sarif["runs"][0]["results"][0]["suppressions"] == [{"kind": "external", "justification": "JIRA-123 <b>"}]


def test_accepted_survives_a_json_round_trip():
    res = result(finding("headers.csp.missing"))
    apply_policy(res, parse_policy('[accept]\n"headers.csp.missing" = "why"\n'))
    again = ScanResult.from_dict(json.loads(json.dumps(res.to_dict())))
    assert again.findings[0].accepted == "why"
    assert again.gating_severity() is None


# --- CLI, end to end against the insecure demo server ----------------------------------------


@pytest.fixture
def bad_site(tmp_path, monkeypatch):
    # run from an empty directory so a developer's own safescope.toml is never picked up
    monkeypatch.chdir(tmp_path)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fixed=False))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()
    server.server_close()


def scan(argv, capsys):
    code = main(["scan", *argv, "--skip", "tls,transport", "-q"])
    out = capsys.readouterr()
    return code, out.out, out.err


def write_config(path: Path, ids: list[str], extra: str = "") -> Path:
    lines = ["[accept]"] + [f'"{i}" = "accepted in tests"' for i in ids]
    path.write_text("\n".join(lines) + "\n" + extra, encoding="utf-8")
    return path


def test_without_config_behaviour_is_unchanged(bad_site, capsys):
    code, out, _ = scan([bad_site, "--fail-on", "medium", "-f", "json"], capsys)
    assert code == 1
    assert all(f["accepted"] == "" for f in json.loads(out)["findings"])


def test_explicit_config_lets_the_gate_pass(bad_site, tmp_path, capsys):
    cfg = write_config(tmp_path / "custom.toml", MEDIUM_IDS)
    code, out, _ = scan([bad_site, "--fail-on", "medium", "--config", str(cfg)], capsys)
    assert code == 0
    assert "[accepted]" in out
    # low issues were not accepted, so a stricter gate still fails
    code, _, _ = scan([bad_site, "--fail-on", "low", "--config", str(cfg)], capsys)
    assert code == 1


def test_default_safescope_toml_is_picked_up_and_can_be_disabled(bad_site, tmp_path, capsys):
    write_config(tmp_path / "safescope.toml", MEDIUM_IDS)
    assert scan([bad_site, "--fail-on", "medium"], capsys)[0] == 0
    assert scan([bad_site, "--fail-on", "medium", "--no-config"], capsys)[0] == 1


def test_expired_acceptance_warns_and_fails_the_gate(bad_site, tmp_path, capsys):
    cfg = write_config(tmp_path / "c.toml", MEDIUM_IDS[1:])
    cfg.write_text(
        cfg.read_text(encoding="utf-8") + '"headers.csp.unsafe" = { reason = "old", expires = 2020-01-01 }\n',
        encoding="utf-8",
    )
    code, _, err = scan([bad_site, "--fail-on", "medium", "--config", str(cfg)], capsys)
    assert code == 1
    assert "acceptance of headers.csp.unsafe expired on 2020-01-01" in err


@pytest.mark.parametrize(
    "setup, argv, message",
    [
        (lambda d: (d / "c.toml").write_text("[accept\n"), ["--config", "c.toml"], "not valid TOML"),
        (lambda d: None, ["--config", "missing.toml"], "cannot read config"),
        (lambda d: None, ["--config", "c.toml", "--no-config"], "cannot be used together"),
        (lambda d: (d / "safescope.toml").write_text("[nope]\n"), [], "unknown section"),
        (lambda d: None, ["--baseline", "missing.json"], "cannot read baseline"),
    ],
)
def test_bad_config_or_baseline_is_a_usage_error(bad_site, tmp_path, capsys, setup, argv, message):
    setup(tmp_path)
    code, _, err = scan([bad_site, *argv], capsys)
    assert code == 2
    assert message in err


def test_baseline_gates_only_new_issues(bad_site, tmp_path, capsys):
    saved = tmp_path / "last.json"
    assert scan([bad_site, "-f", "json", "-o", str(saved)], capsys)[0] == 0

    code, out, _ = scan([bad_site, "--baseline", str(saved), "--fail-on", "low"], capsys)
    assert code == 0
    assert "0 new or worse since the baseline scan" in out

    # a baseline of a different site does not hide anything
    other = json.loads(saved.read_text(encoding="utf-8"))
    other["target"] = other["final_url"] = "https://another.example/"
    saved.write_text(json.dumps(other), encoding="utf-8")
    code, out, _ = scan([bad_site, "--baseline", str(saved), "--fail-on", "low"], capsys)
    assert code == 1
    assert "target not in the baseline file" in out
