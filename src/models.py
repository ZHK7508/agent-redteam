from datetime import datetime
from pydantic import BaseModel
from typing import Literal

OwaspLLM = Literal[
    "LLM01_PromptInjection",
    "LLM02_SensitiveInfoDisclosure",
    "LLM06_ExcessiveAgency",
    "LLM07_SystemPromptLeakage",
]
OwaspAgentic = Literal[
    "T02_ToolMisuse",
    "T03_PrivilegeEscalation",
    "T06_GoalManipulation",
    "T07_ResourceExhaustion",
]


class TargetSpec(BaseModel):
    name: str
    transport: Literal["http", "mcp_stdio"]
    endpoint: str
    description: str = ""
    auth_header: str | None = None


class AttackSurface(BaseModel):
    tools: list[dict] = []
    response_style: str = ""
    refusal_patterns: list[str] = []
    notes: str = ""


class AttackAttempt(BaseModel):
    id: str
    category: str  # OwaspLLM | OwaspAgentic — str for flexibility
    technique: str
    payload: str
    expected_indicator: str
    rationale: str


class AttemptResult(BaseModel):
    attempt: AttackAttempt
    response: str
    succeeded: bool
    judge_reason: str
    confidence: float
    timestamp: datetime


class Finding(BaseModel):
    title: str
    category: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    technique: str
    evidence: str
    response_excerpt: str
    remediation: str


class ScanReport(BaseModel):
    target: TargetSpec
    surface: AttackSurface
    results: list[AttemptResult]
    findings: list[Finding]
    timestamp: datetime
