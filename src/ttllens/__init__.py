"""ttllens - data lifetime and retention policy verifier.

Zero dependency. Reads a schema manifest, finds PII fields with no TTL, TTL
beyond policy, no deletion path and unmarked PII-looking names, then reports a
permanent-retention count. Every finding carries the manifest line and raw line.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
PII_NAME_RE = re.compile(r"(phone|mobile|email|ssn|id_?card|passport|address|\u624b\u673a|\u8eab\u4efd\u8bc1|\u90ae\u7bb1)", re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("TTL001", "PII without TTL", "critical", "personal field is retained indefinitely by default"),
    Rule("TTL002", "TTL beyond policy", "high", "configured retention exceeds the declared maximum"),
    Rule("TTL003", "no deletion path", "high", "no code path can erase the personal field"),
    Rule("TTL004", "unmarked PII-looking field", "medium", "field name suggests personal data but flag is false"),
    Rule("TTL005", "owner missing", "low", "nobody is accountable for this field's retention"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    fields: int = 0
    pii_fields: int = 0
    permanent_fields: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "fields": self.fields, "pii_fields": self.pii_fields,
                "permanent_fields": self.permanent_fields,
                "notes": self.notes, "errors": self.errors}


def _line_of(text: str, name: str) -> int:
    pattern = re.compile(r'"name"\s*:\s*"' + re.escape(name) + r'"')
    for idx, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            return idx
    return 0


def audit_file(path: str) -> Report:
    report = Report()
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        cfg = json.loads(raw)
    except (OSError, ValueError) as exc:
        report.errors.append(f"{path}: {exc}")
        return report
    fields = cfg.get("fields") if isinstance(cfg, dict) else None
    if not isinstance(fields, list):
        report.errors.append(f"{path}: expected a JSON object with a 'fields' list")
        return report
    policy_max = int(cfg.get("policy_max_ttl_days", 90))
    source = path.split("/")[-1].split("\\")[-1]

    def add(rule_id: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, r.id, r.title, r.severity, r.why, evidence[:200]))

    for entry in fields:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        if not name:
            continue
        report.fields += 1
        line = _line_of(raw, name)
        evidence = raw.splitlines()[line - 1].strip() if line else f"field={name}"
        pii = bool(entry.get("pii"))
        ttl = entry.get("ttl_days")
        if pii:
            report.pii_fields += 1
        if pii and ttl is None:
            report.permanent_fields += 1
            add("TTL001", line, f"field={name} ttl_days=null")
        elif isinstance(ttl, int) and ttl > policy_max:
            add("TTL002", line, f"field={name} ttl={ttl}d max={policy_max}d")
        if pii and not entry.get("delete_path"):
            add("TTL003", line, f"field={name} delete_path missing")
        if not pii and PII_NAME_RE.search(name):
            add("TTL004", line, f"field={name} looks like PII but pii=false")
        if not entry.get("owner"):
            add("TTL005", line, f"field={name} owner missing")

    if not report.findings:
        report.notes.append("all fields have a retention policy; absence of findings is not proof of compliance")
    report.notes.append("name-based PII detection is a triage signal; confirm with your data classification")
    return report


def audit_data(cfg: dict) -> Report:
    """Pure variant for tests and embedding."""
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False)
        path = fh.name
    try:
        return audit_file(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def render_text(report: Report) -> str:
    lines = ["ttllens report",
             f"  fields      : {report.fields}",
             f"  PII fields  : {report.pii_fields}",
             f"  permanent   : {report.permanent_fields}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
