from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator


class RiskLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class EvidenceStatus(str, Enum):
    ok = "ok"
    info = "info"
    warning = "warning"
    danger = "danger"
    unknown = "unknown"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UrlScanRequest(StrictModel):
    url: HttpUrl
    network_checks: bool = False


class MessageScanRequest(StrictModel):
    text: str = Field(min_length=1, max_length=20_000)
    channel: str = Field(default="unknown", max_length=40)

    @field_validator("text")
    @classmethod
    def non_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Matn bo‘sh bo‘lmasligi kerak.")
        return value


class EmailScanRequest(StrictModel):
    subject: str = Field(default="", max_length=1_000)
    body: str = Field(min_length=1, max_length=50_000)
    sender: str = Field(default="", max_length=1_000)
    headers: str = Field(default="", max_length=20_000)
    attachment_name: str = Field(default="", max_length=255)
    attachment_content_type: str = Field(default="", max_length=160)
    attachment_size: int | None = Field(default=None, ge=0, le=20_000_000)

    @field_validator("body")
    @classmethod
    def body_non_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Email matni bo‘sh bo‘lmasligi kerak.")
        return value


class UniversalScanRequest(StrictModel):
    content: str = Field(min_length=1, max_length=50_000)
    kind: str = Field(default="auto", pattern="^(auto|url|message|email)$")

    @field_validator("content")
    @classmethod
    def content_non_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Tekshiriladigan ma’lumot bo‘sh bo‘lmasligi kerak.")
        return value


class Evidence(BaseModel):
    key: str = Field(min_length=1, max_length=80)
    label: str = Field(min_length=1, max_length=160)
    status: EvidenceStatus
    detail: str = Field(min_length=1, max_length=1_000)
    weight: int = Field(default=0, ge=0, le=100)
    source: str = Field(default="local-heuristic", min_length=1, max_length=80)


class RiskAssessment(BaseModel):
    score: int = Field(ge=0, le=100)
    level: RiskLevel
    confidence: int = Field(ge=0, le=100)
    reasons: list[str] = Field(default_factory=list)


class ScanResponse(BaseModel):
    scan_id: str
    scanner: str = "url"
    target: str
    normalized_target: str
    risk: RiskAssessment
    summary_uz: str
    evidence: list[Evidence] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    duration_ms: float = Field(ge=0)


class ScanHistoryItem(BaseModel):
    id: str
    scanner: str
    target: str
    normalized_target: str
    risk_score: int
    risk_level: RiskLevel
    confidence: int
    created_at: str


class ScanDetail(ScanHistoryItem):
    summary_uz: str
    evidence: list[dict] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    duration_ms: float


class AssistantExplainRequest(StrictModel):
    scan_id: str = Field(min_length=1, max_length=36)
    question: str = Field(default="Bu natijani tushuntiring.", min_length=1, max_length=2_000)


class AssistantExplainResponse(BaseModel):
    scan_id: str
    answer_uz: str
    evidence_keys: list[str] = Field(default_factory=list)
    disclaimer: str
    sources: list[dict[str, str]] = Field(default_factory=list)
