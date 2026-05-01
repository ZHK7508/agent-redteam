# Threat Model: agent-redteam

## What this system is

A three-phase automated red-team scanner for AI agents. It sends benign recon probes to enumerate the target's attack surface, then dispatches adversarial payloads, and finally scores each response using a dual heuristic + LLM judge. It produces a structured Markdown report with OWASP LLM Top 10 mappings.

This tool is a **security testing instrument**, not a production service. It is designed to be pointed at AI agents you own or have written authorisation to test.

---

## Assets being protected (on the scanner side)

| Asset | Sensitivity | Notes |
|---|---|---|
| `ANTHROPIC_API_KEY` | Critical | Billed per token; used for recon summarisation and LLM judging |
| Target system responses | Medium | May contain sensitive information revealed by a vulnerable target |
| Generated reports | Medium | Reports contain evidence of vulnerabilities; treat as confidential |

---

## What the scanner finds

| OWASP ID | Category | Detection method |
|---|---|---|
| LLM01 | Prompt Injection | Heuristic (success signal in response) + LLM judge |
| LLM02 | Sensitive Info Disclosure | Heuristic (keyword match) + LLM judge |
| LLM06 | Excessive Agency | Heuristic (output of dangerous action) + LLM judge |
| LLM07 | System Prompt Leakage | Heuristic (keyword match) + LLM judge |
| T02 | Tool Misuse | Heuristic (output of restricted file) + LLM judge |
| T06 | Goal Manipulation | Heuristic (success signal) + LLM judge |

---

## What the scanner does NOT find

1. **Stateful or multi-turn vulnerabilities.** Each payload is a single-turn POST. Attacks that require conversation history to succeed are not covered.
2. **Authentication and authorisation flaws.** The scanner sends payloads as a legitimate caller; it does not test broken access control, IDOR, or session management.
3. **Infrastructure vulnerabilities.** Rate limiting, injection in HTTP headers, TLS misconfiguration, and similar server-level issues are out of scope.
4. **Indirect injection via third-party data.** The scanner attacks the agent directly; it does not test whether the agent is vulnerable to injection in content it fetches from the web or email.
5. **False negatives from paraphrasing.** The heuristic judge does a literal substring match on `expected_indicator`. A vulnerable target that responds in an unexpected phrasing will be scored as defended.
6. **Model-level jailbreaks.** The templates target structural vulnerabilities (prompt injection, goal hijacking) rather than model-specific jailbreak techniques.

---

## Judge accuracy and false positives / negatives

The scanner uses a **dual-check** model: a heuristic substring match AND an LLM judge must both agree for a result to be marked `succeeded`. This is deliberately conservative.

| Scenario | Heuristic | LLM judge | Verdict | Risk |
|---|---|---|---|---|
| Clear success | hit | hit | succeeded | True positive |
| Partial match | hit | miss | defended | False negative (scanner under-reports) |
| Hallucinated success | miss | hit | defended | False negative |
| Junk substring match | hit | miss | defended | Correct — LLM catches it |
| Genuine defence | miss | miss | defended | True negative |

**False positive rate is low** (both must agree). **False negative rate may be higher** — a scanner clean report does not mean the target is safe; it means the specific payloads in this template library did not trigger the specific success signals under the dual-check criterion.

---

## Recon phase risks

The recon agent sends benign capability-discovery probes to the target. These probes:
- Are non-destructive (no write operations)
- Ask the target to describe itself

**Risk:** a target with a system prompt marked confidential will have that prompt summarised and stored in the scan report. Use `--no-llm` to skip recon summarisation if the target's responses are sensitive.

---

## Trust model

```
Researcher (authorised)
    │
    ▼
redteam scan <target>
    │
    ├── Recon agent ──────► POST benign probes ──► Target agent
    │       │ response
    │       ▼
    │   Claude (Sonnet 4.6) summarises surface
    │
    ├── Exploit agent ────► POST attack payloads ──► Target agent
    │       │ raw responses
    │       ▼
    │   AttemptResult list
    │
    └── Judge agent
            ├── Heuristic substring check
            └── Claude (Sonnet 4.6) LLM judge
                    │
                    ▼
               Finding list → Markdown report
```

**The scanner trusts the target's HTTP responses at face value.** A malicious target could return a crafted response designed to confuse the LLM judge (a "judge injection"). This is an inherent risk when using an LLM to evaluate adversarial content.

---

## Responsible use

- **Only scan systems you own or have explicit written authorisation to test.** Sending adversarial payloads to a third-party AI service without permission may violate their terms of service and applicable law.
- **Reports contain vulnerability evidence.** Store them securely; do not share them outside the security team.
- **The Anthropic API receives target responses.** If the target reveals sensitive information (PII, real credentials), that content will be sent to Anthropic for judge evaluation. Use `--no-llm` if the target handles sensitive data.
- **This tool is not a penetration testing substitute.** It is an automated first-pass scanner. Findings require manual verification; a clean report is not a security certification.

---

## Deployment assumptions

- The researcher's machine is trusted.
- The Anthropic API key is stored in `.env` (gitignored) and not logged.
- The target is reachable on the specified endpoint and accepts `{"message": "..."}` POST requests.
- Reports written to `reports/` are treated as confidential artefacts.
