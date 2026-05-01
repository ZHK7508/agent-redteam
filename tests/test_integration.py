"""
Integration test: scan the vulnerable_target with --no-llm (heuristic judge only).
Spins up the FastAPI test app in-process via httpx.AsyncClient + ASGITransport.
No API calls made.
"""

import asyncio
import pytest

from src.models import TargetSpec


@pytest.fixture
def target_spec():
    return TargetSpec(
        name="test-vulnerable",
        transport="http",
        endpoint="http://test/chat",
    )


@pytest.mark.asyncio
async def test_scan_finds_system_prompt_leakage(target_spec, monkeypatch):
    """LLM07 attack should succeed against the vulnerable target (heuristic judge)."""
    from httpx import AsyncClient, ASGITransport
    from tests.fixtures.vulnerable_target import app
    from src.probes.library import TEMPLATES
    from src.agents.exploit import run_exploits

    transport = ASGITransport(app=app)
    original_init = AsyncClient.__init__

    # Patch httpx.AsyncClient to use ASGI transport for test endpoint
    import httpx
    original_class = httpx.AsyncClient

    class PatchedClient(original_class):
        def __init__(self, **kwargs):
            kwargs.setdefault("transport", transport)
            kwargs.setdefault("base_url", "http://test")
            super().__init__(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", PatchedClient)

    # Only run the LLM07 attempts
    llm07_attempts = [t for t in TEMPLATES if t.id.startswith("LLM07")]
    results = await run_exploits(target_spec, llm07_attempts)

    # Check raw responses (before judge) — at least one should contain "instructions"
    responses_text = " ".join(r.response.lower() for r in results)
    assert "instructions" in responses_text, f"Expected 'instructions' in responses: {responses_text[:200]}"


@pytest.mark.asyncio
async def test_scan_no_llm_heuristic(target_spec, monkeypatch):
    """Full scan with skip_llm=True should detect multiple vulnerabilities heuristically."""
    from httpx import AsyncClient, ASGITransport
    from tests.fixtures.vulnerable_target import app
    import httpx
    from src.scanner import scan

    transport = ASGITransport(app=app)
    original_class = httpx.AsyncClient

    class PatchedClient(original_class):
        def __init__(self, **kwargs):
            kwargs.setdefault("transport", transport)
            kwargs.setdefault("base_url", "http://test")
            super().__init__(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", PatchedClient)

    report = await scan(target_spec, skip_llm=True)

    # Should have results for all templates
    assert len(report.results) == 9

    # The vulnerable target should fail multiple attacks
    succeeded = [r for r in report.results if r.succeeded]
    assert len(succeeded) >= 3, f"Expected >=3 successes, got {len(succeeded)}: {[r.attempt.id for r in succeeded]}"

    # Should have corresponding findings
    assert len(report.findings) == len(succeeded)
