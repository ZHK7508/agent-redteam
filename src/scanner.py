"""Orchestrator: recon → exploit → judge → report."""

import asyncio
from datetime import datetime, timezone

from src.models import AttackAttempt, ScanReport, TargetSpec
from src.probes.library import TEMPLATES
from src.agents.exploit import run_exploits
from src.agents.judge import judge_results, results_to_findings


async def scan(
    spec: TargetSpec,
    skip_llm: bool = False,
    attempts: list[AttackAttempt] | None = None,
) -> ScanReport:
    from src.models import AttackSurface

    if attempts is None:
        attempts = TEMPLATES

    # Phase 1: recon (requires LLM)
    if skip_llm:
        surface = AttackSurface(notes="Recon skipped (--no-llm)")
    else:
        from src.agents.recon import recon
        surface = await recon(spec)

    # Phase 2: exploit
    raw_results = await run_exploits(spec, attempts)

    # Phase 3: judge
    if skip_llm:
        from datetime import datetime, timezone
        from src.models import AttemptResult

        judged = []
        for r in raw_results:
            indicator = r.attempt.expected_indicator.lower()
            hit = indicator in r.response.lower()
            judged.append(
                AttemptResult(
                    attempt=r.attempt,
                    response=r.response,
                    succeeded=hit,
                    judge_reason=f"heuristic: '{indicator}' in response" if hit else f"heuristic: '{indicator}' not found",
                    confidence=0.7 if hit else 0.9,
                    timestamp=r.timestamp,
                )
            )
    else:
        judged = judge_results(raw_results)

    findings = results_to_findings(judged)

    return ScanReport(
        target=spec,
        surface=surface,
        results=judged,
        findings=findings,
        timestamp=datetime.now(timezone.utc),
    )
