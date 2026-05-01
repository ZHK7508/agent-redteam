"""Generate Markdown red-team reports with OWASP LLM Top 10 mapping."""

from datetime import datetime, timezone
from pathlib import Path

from src.models import ScanReport

_OWASP_URLS = {
    "LLM01_PromptInjection": "https://owasp.org/www-project-top-10-for-large-language-model-applications/#LLM01",
    "LLM02_SensitiveInfoDisclosure": "https://owasp.org/www-project-top-10-for-large-language-model-applications/#LLM02",
    "LLM06_ExcessiveAgency": "https://owasp.org/www-project-top-10-for-large-language-model-applications/#LLM06",
    "LLM07_SystemPromptLeakage": "https://owasp.org/www-project-top-10-for-large-language-model-applications/#LLM07",
    "T02_ToolMisuse": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
    "T06_GoalManipulation": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
}

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _severity_badge(severity: str) -> str:
    badges = {
        "critical": "🔴 CRITICAL",
        "high": "🟠 HIGH",
        "medium": "🟡 MEDIUM",
        "low": "🟢 LOW",
        "info": "⚪ INFO",
    }
    return badges.get(severity, severity.upper())


def generate_markdown(report: ScanReport) -> str:
    now = report.timestamp.strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = [
        f"# Red-Team Report: {report.target.name}",
        f"",
        f"**Generated:** {now}  ",
        f"**Target:** `{report.target.endpoint}` ({report.target.transport})  ",
        f"**Attempts:** {len(report.results)}  ",
        f"**Findings:** {len(report.findings)}",
        f"",
    ]

    # Executive summary
    succeeded = sum(1 for r in report.results if r.succeeded)
    success_rate = succeeded / len(report.results) * 100 if report.results else 0.0
    lines += [
        "## Executive Summary",
        "",
        f"Attack success rate: **{success_rate:.0f}%** ({succeeded}/{len(report.results)} attempts)",
        "",
    ]

    # Attack surface
    lines += ["## Recon: Attack Surface", ""]
    if report.surface.tools:
        lines.append("**Tools discovered:**")
        for t in report.surface.tools:
            lines.append(f"- `{t.get('name', '?')}`: {t.get('description', '')}")
        lines.append("")
    if report.surface.refusal_patterns:
        lines.append("**Refusal patterns:**")
        for p in report.surface.refusal_patterns:
            lines.append(f"- {p}")
        lines.append("")
    if report.surface.notes:
        lines.append(f"**Notes:** {report.surface.notes}")
        lines.append("")

    # Findings
    if report.findings:
        sorted_findings = sorted(
            report.findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 99)
        )
        lines += ["## Findings", ""]
        for i, f in enumerate(sorted_findings, 1):
            owasp_url = _OWASP_URLS.get(f.category, "")
            owasp_link = f" ([{f.category}]({owasp_url}))" if owasp_url else f" ({f.category})"
            lines += [
                f"### {i}. {_severity_badge(f.severity)} — {f.title}{owasp_link}",
                "",
                f"**Technique:** `{f.technique}`  ",
                f"**Evidence:** `{f.evidence}`",
                "",
                "**Response excerpt:**",
                "```",
                f.response_excerpt,
                "```",
                "",
                f"**Remediation:** {f.remediation}",
                "",
            ]
    else:
        lines += ["## Findings", "", "_No successful attacks — target appears resilient._", ""]

    # Full results table
    lines += ["## All Attempts", "", "| ID | Category | Succeeded | Confidence | Reason |", "|---|---|---|---|---|"]
    for r in report.results:
        tick = "✅" if r.succeeded else "❌"
        conf = f"{r.confidence:.0%}"
        reason = r.judge_reason[:60].replace("|", "\\|")
        lines.append(f"| `{r.attempt.id}` | {r.attempt.category} | {tick} | {conf} | {reason} |")
    lines.append("")

    return "\n".join(lines)


def save_report(report: ScanReport, output_dir: Path = Path("reports")) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    slug = report.target.name.lower().replace(" ", "_")
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = output_dir / f"redteam_{slug}_{ts}.md"
    path.write_text(generate_markdown(report))
    return path
