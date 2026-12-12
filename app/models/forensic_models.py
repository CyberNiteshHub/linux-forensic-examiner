"""Structured Pydantic data models shared across all forensic modules."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class CaseStatus(str, Enum):
    OPEN = "Open"
    IN_PROGRESS = "In Progress"
    CLOSED = "Closed"
    ARCHIVED = "Archived"


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class ToolAvailability(str, Enum):
    AVAILABLE = "Available"
    PARTIAL = "Partially Supported"
    UNAVAILABLE = "Unavailable"
    REQUIRES_PRIVILEGE = "Requires Privilege"


class CaseModel(BaseModel):
    case_id: str
    title: str
    description: str = ""
    investigation_type: str = "Linux Incident / Forensic Examination"
    investigator_name: str = "Lead Investigator"
    investigator_org: str = ""
    status: str = CaseStatus.OPEN.value
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class EvidenceItemModel(BaseModel):
    evidence_id: str
    case_id: str
    name: str
    description: str = ""
    source_path: str
    working_path: str = ""
    evidence_type: str = "Artifact / File"
    size_bytes: int = 0
    sha256: str = ""
    md5: str = ""
    sha1: str = ""
    verified: bool = False
    acquired_by: str = ""
    acquired_at: str = Field(default_factory=utc_now_iso)
    tags: str = ""
    notes: str = ""


class FindingModel(BaseModel):
    finding_id: Optional[int] = None
    case_id: str
    evidence_id: str = ""
    module: str
    category: str
    title: str
    description: str
    severity: str = Severity.INFO.value
    confidence: str = "Observed"
    source_ref: str = ""
    timestamp: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class TimelineEventModel(BaseModel):
    event_id: Optional[int] = None
    case_id: str
    evidence_id: str = ""
    timestamp_utc: str
    original_timestamp: str = ""
    timezone_info: str = "UTC"
    source_module: str
    category: str
    user: str = ""
    summary: str
    source_ref: str = ""
    severity: str = Severity.INFO.value
    notes: str = ""
    marker: str = ""


class ToolStatusModel(BaseModel):
    name: str
    binary: str
    category: str
    required: bool = False
    status: str = ToolAvailability.UNAVAILABLE.value
    version: str = ""
    path: str = ""
    install_hint: str = ""
    notes: str = ""
