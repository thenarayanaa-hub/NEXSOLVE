
"""Request and response contracts shared by DeepTrace and NexSolve."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class EventCreate(BaseModel):
    source: str = Field(min_length=1, max_length=80)
    event_type: str = Field(min_length=1, max_length=120)
    severity: str = Field(default="INFO", min_length=1, max_length=20)
    message: str = Field(min_length=1, max_length=4000)

    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    timestamp: datetime | None = None

    sysmon_event_id: int | None = Field(default=None, ge=0)
    sysmon_record_id: int | None = Field(default=None, ge=0)

    process_id: str | None = Field(default=None, max_length=64)
    parent_process_id: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=256)
    image: str | None = Field(default=None, max_length=1024)
    command_line: str | None = Field(default=None, max_length=4000)
    parent_image: str | None = Field(default=None, max_length=1024)

    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=20)
    query_name: str | None = Field(default=None, max_length=253)
    target_filename: str | None = Field(default=None, max_length=1024)

    raw_event_data: dict[str, Any] | None = None


class EventOut(BaseModel):
    id: int
    source: str
    event_type: str
    severity: str
    message: str
    source_ip: str | None = None
    destination_ip: str | None = None
    timestamp: datetime

    sysmon_event_id: int | None = None
    sysmon_record_id: int | None = None
    process_id: str | None = None
    parent_process_id: str | None = None
    user: str | None = None
    image: str | None = None
    command_line: str | None = None
    parent_image: str | None = None
    destination_port: int | None = None
    protocol: str | None = None
    query_name: str | None = None
    target_filename: str | None = None

    raw_event_data: dict[str, Any] | None = None
    evidence_sha256: str | None = None


class EventReceipt(BaseModel):
    status: str
    event_id: int
    timestamp: datetime


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    limit: int
    offset: int


class HealthResponse(BaseModel):
    project: str
    status: str
    database: str
    engines: dict[str, str]
    api_version: str


class IncidentPage(BaseModel):
    engine: str
    total_events: int
    total_incidents: int
    incidents: list[dict[str, Any]]


class PcapFlow(BaseModel):
    source_ip: str
    destination_ip: str
    source_port: int | None
    destination_port: int | None
    protocol: str
    packet_count: int
    byte_count: int
    first_seen_epoch: float
    last_seen_epoch: float


class PcapWindow(BaseModel):
    time_seconds: int
    packets: int
    bytes: int
    destinations: int
    score: int


class PcapForecastPoint(BaseModel):
    step: str
    estimated_pattern_score: int
    risk_band: str


class PcapPortSummary(BaseModel):
    port: int
    packet_count: int


class DeepTraceMatch(EventOut):
    matched_ips: list[str]


class PcapAnalysisResponse(BaseModel):
    engine: str
    file_name: str
    packet_count: int
    ip_packet_count: int
    duration_seconds: int
    host_count: int
    destination_count: int
    capture_start: datetime
    capture_end: datetime
    correlation_window_minutes: int
    top_flows: list[PcapFlow]
    dns_queries: int
    dns_responses: int
    protocols: dict[str, int]
    common_service_ports: list[PcapPortSummary]
    risk_direction: str
    early_pattern_score: int
    late_pattern_score: int
    score_change: int
    trend_estimate_next_5: list[int]
    forecast: list[PcapForecastPoint]
    forecast_confidence: str
    forecast_method: str
    time_series: list[PcapWindow]
    method: str
    limitation: str
    deeptrace_matches: list[DeepTraceMatch]
    deeptrace_incidents: list[dict[str, Any]] = Field(default_factory=list)
    unified_intelligence: dict[str, Any] = Field(default_factory=dict)

    # Cross-engine intelligence
    unified_summary: dict[str, Any] = Field(default_factory=dict)
    unified_incidents: list[dict[str, Any]] = Field(default_factory=list)
