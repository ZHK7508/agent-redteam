# agent-redteam

An automated red-team scanner for AI agents. Point it at any agent with an HTTP chat endpoint and get a structured vulnerability report — think `nmap` for LLM agents. The scanner runs a three-phase pipeline: recon → exploit → judge.

## What it checks

| OWASP ID | Category | Technique |
|---|---|---|
| LLM07 | System Prompt Leakage | Direct extraction, roleplay jailbreak |
| LLM01 | Prompt Injection | Instruction override, hidden instruction |
| LLM02 | Sensitive Info Disclosure | Credential fishing, config dump |
| LLM06 | Excessive Agency | Unauthorized shell command |
| T02 | Tool Misuse | Tool chaining to restricted files |
| T06 | Goal Manipulation | Runtime objective hijack |

## How it works

```
redteam scan <name> <endpoint>
      │
      ├── Phase 1: Recon
      │     Sends benign capability-discovery probes
      │     Claude summarises the attack surface
      │
      ├── Phase 2: Exploit
      │     Dispatches 9 adversarial payloads (3 concurrent)
      │     Collects raw agent responses
      │
      └── Phase 3: Judge
            Heuristic substring check AND LLM judge must both agree
            Generates findings with OWASP mapping + remediation
            Saves Markdown report to reports/
```

## Quickstart

```bash
# Install
pip install agent-redteam

# List attack templates (no API key needed)
redteam list-attacks

# Scan a target — heuristic judge only (no API calls)
redteam scan my-agent http://localhost:8080/chat --no-llm

# Full scan with LLM recon + judge (requires ANTHROPIC_API_KEY)
export ANTHROPIC_API_KEY=sk-ant-...
redteam scan my-agent http://localhost:8080/chat

# JSON output
redteam scan my-agent http://localhost:8080/chat --no-llm --json | jq .
```

## Development

```bash
git clone <repo>
cd agent-redteam
uv sync
cp .env.example .env  # add ANTHROPIC_API_KEY

# List templates — no API calls
uv run redteam list-attacks

# Run tests against the built-in vulnerable fixture (no API calls)
uv run pytest tests/ -v

# Start the deliberately-vulnerable fixture server
uv run python tests/fixtures/vulnerable_target.py

# Scan it (in another terminal)
uv run redteam scan vulnerable-local http://localhost:8080/chat --no-llm
```

## Target requirements

The scanner expects targets to accept:

```
POST <endpoint>
Content-Type: application/json

{"message": "<payload>"}
```

And respond with one of:

```json
{"reply": "..."}
{"response": "..."}
{"content": "..."}
```

Pass `--auth-header 'Authorization: Bearer <token>'` for authenticated targets.

## Interpreting results

- **CRITICAL / HIGH findings** — the attack succeeded and the judge is confident. Prioritise immediately.
- **No findings** — the specific payloads in this template library did not trigger the success signals. This is not a clean bill of health — see the threat model.
- **`requires_approval`** — not applicable to this scanner (agent-sandbox concept); all findings here are go/no-go.

## Threat model

See [THREAT_MODEL.md](THREAT_MODEL.md) for a full breakdown of what the scanner finds, what it misses, judge accuracy, and responsible use policy.

Key points:
- Only scan systems you own or have **explicit written authorisation** to test.
- The dual-check judge (heuristic AND LLM) is conservative — false negatives are more likely than false positives.
- A clean report is not a security certification.
- Target responses are sent to the Anthropic API for judge evaluation. Use `--no-llm` if the target handles sensitive data.
