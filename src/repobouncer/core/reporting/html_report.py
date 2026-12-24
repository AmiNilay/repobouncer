"""Self-contained HTML report.

Security properties: Jinja2 auto-escaping is on for every value; the page has no scripts and a
restrictive Content-Security-Policy; only https:// reference links become clickable (with
rel=noopener noreferrer); evidence can be omitted entirely for reports that will be shared.
"""
from __future__ import annotations

from jinja2 import Environment, StrictUndefined

from repobouncer.core.models import Finding, SecurityReport

_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>RepoBouncer report {{ report.scan_id }}</title>
<style>
:root{--bg:#fff;--fg:#1a1d21;--muted:#5b6470;--card:#f6f7f9;--line:#dde1e6;--ok:#15803d;--bad:#b91c1c;--warn:#a16207;
--critical:#dc2626;--high:#ea580c;--medium:#ca8a04;--low:#2563eb;--info:#64748b}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--fg:#e6e9ee;--muted:#9aa4b2;--card:#171d25;--line:#2a323d;--ok:#4ade80;--bad:#f87171;--warn:#facc15}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 12px}
.muted{color:var(--muted)}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.status{display:inline-block;padding:2px 10px;border-radius:4px;font-weight:600;color:#fff}
.status.pass{background:var(--ok)}.status.fail{background:var(--bad)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:16px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:10px 12px}
.stat b{display:block;font-size:22px}
.badge{display:inline-block;padding:1px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:600}
.sev-CRITICAL{background:var(--critical)}.sev-HIGH{background:var(--high)}.sev-MEDIUM{background:var(--medium)}
.sev-LOW{background:var(--low)}.sev-INFO{background:var(--info)}
.finding{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--info);border-radius:6px;padding:12px 14px;margin:10px 0}
.finding.CRITICAL{border-left-color:var(--critical)}.finding.HIGH{border-left-color:var(--high)}
.finding.MEDIUM{border-left-color:var(--medium)}.finding.LOW{border-left-color:var(--low)}
.finding h3{margin:0 0 6px;font-size:15px}
.finding dl{margin:8px 0 0;display:grid;grid-template-columns:110px 1fr;gap:4px 12px}
.finding dt{color:var(--muted)}.finding dd{margin:0;word-break:break-word}
pre{margin:0;white-space:pre-wrap;word-break:break-all}
.notice{border:1px solid var(--warn);color:var(--warn);border-radius:6px;padding:8px 12px;margin:8px 0}
a{color:inherit}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
@media (max-width:600px){.finding dl{grid-template-columns:1fr}}
</style>
</head>
<body><main>
<h1>RepoBouncer security report</h1>
<div class="muted mono">scan {{ report.scan_id }} &middot; {{ report.created_at.strftime('%Y-%m-%d %H:%M:%S') }} UTC &middot;
RepoBouncer {{ report.repobouncer_version }}{% if report.commit_hash %} &middot; commit {{ report.commit_hash[:12] }}{% endif %}{% if report.branch %} &middot; {{ report.branch }}{% endif %}</div>
<p>Target: <span class="mono">{{ report.target_path }}</span>{% if report.staged_only %} (staged files){% elif report.history %} (Git history){% endif %}<br>
Policy: <span class="status {{ 'pass' if report.policy_passed else 'fail' }}">{{ 'PASSED' if report.policy_passed else 'FAILED' }}</span></p>
{% for reason in report.policy_failure_reasons %}<div class="notice">{{ reason }}</div>{% endfor %}
{% for name, reason in report.summary.scanners_failed.items() %}<div class="notice"><b>{{ name }} did not run:</b> {{ reason }}. Results do not cover this scanner.</div>{% endfor %}
{% for w in report.exception_warnings %}<div class="notice">{{ w }}</div>{% endfor %}

<div class="grid">
<div class="stat"><b>{{ report.summary.total_findings }}</b>findings</div>
<div class="stat"><b>{{ report.summary.critical_count }}</b>critical</div>
<div class="stat"><b>{{ report.summary.high_count }}</b>high</div>
<div class="stat"><b>{{ report.summary.medium_count }}</b>medium</div>
<div class="stat"><b>{{ report.summary.low_count }}</b>low</div>
<div class="stat"><b>{{ report.summary.info_count }}</b>info</div>
{% if report.history %}<div class="stat"><b>{{ report.summary.commits_scanned or 0 }}</b>commits scanned</div>
{% else %}<div class="stat"><b>{{ report.summary.files_scanned }}</b>files scanned</div>{% endif %}
<div class="stat"><b>{{ '%.1f'|format(report.summary.duration_seconds) }}s</b>duration</div>
</div>
<p class="muted">Scanners run: {{ report.summary.scanners_run|join(', ') or 'none' }}.
By category: secrets {{ report.summary.secrets_count }}, code {{ report.summary.sast_count }},
dependencies {{ report.summary.dependencies_count }}, configuration {{ report.summary.configuration_count }}.</p>

{% macro render(f) %}
<div class="finding {{ f.severity.value }}">
<h3><span class="badge sev-{{ f.severity.value }}">{{ f.severity.value }}</span> {{ f.description }}</h3>
<div class="muted mono">{{ f.finding_id }} &middot; {{ f.category.value }} &middot; {{ f.scanner_name }} &middot; {{ f.rule_id }}</div>
<dl>
<dt>Location</dt><dd class="mono">{{ f.file_path }}{% if f.line_number %}:{{ f.line_number }}{% endif %}</dd>
{% if include_evidence and f.evidence %}<dt>Evidence</dt><dd><pre class="mono">{{ f.evidence }}</pre></dd>{% endif %}
{% if f.remediation %}<dt>Remediation</dt><dd>{{ f.remediation }}</dd>{% endif %}
{% if f.reference_links %}<dt>References</dt><dd>{% for l in f.reference_links %}{% if l.startswith('https://') %}<a href="{{ l }}" rel="noopener noreferrer nofollow">{{ l }}</a>{% else %}{{ l }}{% endif %}{% if not loop.last %}<br>{% endif %}{% endfor %}</dd>{% endif %}
</dl></div>
{% endmacro %}

<h2>Confirmed findings ({{ confirmed|length }})</h2>
{% for f in confirmed %}{{ render(f) }}{% else %}<p class="muted">None.</p>{% endfor %}

<h2>Potential findings ({{ potential|length }})</h2>
<p class="muted">Heuristic or lower-confidence results. They need human review and do not block commits by themselves.</p>
{% for f in potential %}{{ render(f) }}{% else %}<p class="muted">None.</p>{% endfor %}

{% if report.exceptions_applied %}
<h2>Suppressed by approved exceptions ({{ report.exceptions_applied|length }})</h2>
<table><tr><th>Finding</th><th>Rule</th><th>File</th><th>Reason</th><th>Approved by</th><th>Expires</th></tr>
{% for e in report.exceptions_applied %}<tr><td class="mono">{{ e.finding_id }}</td><td>{{ e.rule_id }}</td><td class="mono">{{ e.file }}</td><td>{{ e.reason }}</td><td>{{ e.approved_by }}</td><td>{{ e.expires }}</td></tr>{% endfor %}</table>
{% endif %}

<p class="muted" style="margin-top:40px">Static analysis and dependency databases cannot find every vulnerability; a clean report is not proof of security.
{% if include_evidence %}This report contains short code excerpts: do not publish it for private repositories.{% endif %}</p>
</main></body></html>
"""

_env = Environment(autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
_template = _env.from_string(_TEMPLATE)


def _split(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    return [f for f in findings if f.confirmed], [f for f in findings if not f.confirmed]


def render_html(report: SecurityReport, *, include_evidence: bool = True) -> str:
    """Render the report as a standalone HTML document."""
    confirmed, potential = _split(report.findings)
    return _template.render(
        report=report, confirmed=confirmed, potential=potential, include_evidence=include_evidence
    )
