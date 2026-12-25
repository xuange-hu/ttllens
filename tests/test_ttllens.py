"""ttllens tests: retention policy rules and dual-format consistency."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ttllens import audit_file, passes, render_json, render_text  # noqa: E402


def write(tmp_path: Path, fields: list[dict], **kwargs):
    cfg = {"policy_max_ttl_days": 90, "fields": fields, **kwargs}
    path = tmp_path / "schema.json"
    path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    return str(path)


def field(**kwargs):
    base = dict(name="blob", pii=True, ttl_days=30, delete_path="jobs.purge", owner="team")
    base.update(kwargs)
    return base


def test_clean_field(tmp_path):
    report = audit_file(write(tmp_path, [field()]))
    assert not report.findings
    assert report.permanent_fields == 0


def test_pii_without_ttl(tmp_path):
    report = audit_file(write(tmp_path, [field(ttl_days=None)]))
    assert "TTL001" in {f.rule for f in report.findings}
    assert report.permanent_fields == 1


def test_ttl_beyond_policy(tmp_path):
    report = audit_file(write(tmp_path, [field(ttl_days=365)]))
    assert "TTL002" in {f.rule for f in report.findings}


def test_no_delete_path(tmp_path):
    report = audit_file(write(tmp_path, [field(delete_path=None)]))
    assert "TTL003" in {f.rule for f in report.findings}


def test_unmarked_pii_name(tmp_path):
    report = audit_file(write(tmp_path, [field(name="user_phone", pii=False)]))
    assert "TTL004" in {f.rule for f in report.findings}


def test_owner_missing(tmp_path):
    report = audit_file(write(tmp_path, [field(owner="")]))
    assert "TTL005" in {f.rule for f in report.findings}


def test_counts_fields_and_pii(tmp_path):
    report = audit_file(write(tmp_path, [field(), field(name="blob2", pii=False)]))
    assert report.fields == 2 and report.pii_fields == 1


def test_text_json_and_gate(tmp_path):
    report = audit_file(write(tmp_path, [field(ttl_days=None)]))
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("ttllens.__main__")
    assert cli.main(['--manifest', str(tmp_path / "missing-input")]) == 2
