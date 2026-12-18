"""FastAPI application for the combined DeepTrace + NexSolve platform."""

import hashlib
import json
import logging
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Annotated
from backend.agentshield import router as agentshield_router
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    String,
    Text,
    create_engine,
    func,
    or_,
    text,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from starlette.concurrency import run_in_threadpool

from backend.api.schemas import (
    EventCreate,
    EventOut,
    EventPage,
    EventReceipt,
    HealthResponse,
    IncidentPage,
    PcapAnalysisResponse,
)
from backend.deeptrace.engine import (
    CORRELATION_WINDOW_MINUTES,
    SEVERITY_WEIGHTS,
    build_incidents,
)
from backend.detection_engine import analyze_event
from backend.nexsolve.pcap import (
    MAX_CAPTURE_BYTES,
    MAX_CAPTURE_MB,
    MAX_CAPTURE_PACKETS,
    PcapError,
    analyze_pcap,
)


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("deeptrace")

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
FRONTEND_DIR = BASE_DIR / "frontend"

DATA_DIR.mkdir(exist_ok=True)

DATABASE_URL = f"sqlite:///{DATA_DIR / 'events.db'}"
API_VERSION = "1.2.0"

db_engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=db_engine,
    autocommit=False,
    autoflush=False,
)

Base = declarative_base()


class Event(Base):
    """Normalized event and forensic evidence record."""

    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String(80), nullable=False, index=True)
    event_type = Column(String(120), nullable=False)
    severity = Column(String(20), nullable=False, default="INFO", index=True)
    message = Column(String(4000), nullable=False)

    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)

    sysmon_event_id = Column(Integer, nullable=True)
    sysmon_record_id = Column(Integer, nullable=True)

    process_id = Column(String(64), nullable=True, index=True)
    parent_process_id = Column(String(64), nullable=True, index=True)
    user = Column(String(256), nullable=True)
    image = Column(String(1024), nullable=True)
    command_line = Column(String(4000), nullable=True)
    parent_image = Column(String(1024), nullable=True)

    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    query_name = Column(String(253), nullable=True)
    target_filename = Column(String(1024), nullable=True)

    raw_event_data = Column(Text, nullable=True)
    evidence_sha256 = Column(String(64), nullable=True, index=True)


class ThreatAlert(Base):
    """Persistent detection alert linked to endpoint evidence."""

    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, nullable=False, index=True)

    alert_type = Column(String(120), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    risk_score = Column(Integer, nullable=False, default=0)
    description = Column(String(2000), nullable=False)

    event_type = Column(String(120), nullable=True)
    computer = Column(String(256), nullable=True)
    process = Column(String(1024), nullable=True)
    command_line = Column(String(4000), nullable=True)
    destination_ip = Column(String(64), nullable=True)

    timestamp = Column(String(80), nullable=True)
    evidence_sha256 = Column(String(64), nullable=True)

    status = Column(String(30), nullable=False, default="OPEN", index=True)
    detected_at = Column(DateTime(timezone=True), nullable=False)


Base.metadata.create_all(bind=db_engine)


def migrate_database():
    """Add missing columns and indexes without deleting existing records."""

    columns = {
        "sysmon_event_id": "INTEGER",
        "sysmon_record_id": "INTEGER",
        "process_id": "VARCHAR(64)",
        "parent_process_id": "VARCHAR(64)",
        "user": "VARCHAR(256)",
        "image": "VARCHAR(1024)",
        "command_line": "VARCHAR(4000)",
        "parent_image": "VARCHAR(1024)",
        "destination_port": "INTEGER",
        "protocol": "VARCHAR(20)",
        "query_name": "VARCHAR(253)",
        "target_filename": "VARCHAR(1024)",
        "raw_event_data": "TEXT",
        "evidence_sha256": "VARCHAR(64)",
    }

    with db_engine.begin() as connection:
        existing = {
            row[1]
            for row in connection.execute(text("PRAGMA table_info(events)"))
        }

        for column_name, column_type in columns.items():
            if column_name not in existing:
                connection.execute(
                    text(
                        f"ALTER TABLE events ADD COLUMN "
                        f"{column_name} {column_type}"
                    )
                )

        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_events_process_id "
                "ON events (process_id)"
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_events_parent_process_id "
                "ON events (parent_process_id)"
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_events_evidence_sha256 "
                "ON events (evidence_sha256)"
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_threat_alerts_event_id "
                "ON threat_alerts (event_id)"
            )
        )


migrate_database()


app = FastAPI(
    title="DEEPTRACE + NEXSOLVE API",
    description=(
        "Shared event ingestion, forensic incident reconstruction, "
        "automated threat detection, and PCAP traffic analysis."
    ),
    version=API_VERSION,
    openapi_url="/api/openapi.json",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)
app.include_router(agentshield_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def canonical_json(value: dict) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def calculate_evidence_hash(raw_data: dict | None) -> str | None:
    if raw_data is None:
        return None

    encoded = canonical_json(raw_data).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def parse_raw_event_data(value: str | None) -> dict | None:
    if not value:
        return None

    try:
        result = json.loads(value)
        return result if isinstance(result, dict) else None
    except (TypeError, json.JSONDecodeError):
        return None


def serialize_event(event: Event) -> dict:
    return {
        "id": event.id,
        "source": event.source,
        "event_type": event.event_type,
        "severity": event.severity,
        "message": event.message,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "timestamp": utc_datetime(event.timestamp),
        "sysmon_event_id": event.sysmon_event_id,
        "sysmon_record_id": event.sysmon_record_id,
        "process_id": event.process_id,
        "parent_process_id": event.parent_process_id,
        "user": event.user,
        "image": event.image,
        "command_line": event.command_line,
        "parent_image": event.parent_image,
        "destination_port": event.destination_port,
        "protocol": event.protocol,
        "query_name": event.query_name,
        "target_filename": event.target_filename,
        "raw_event_data": parse_raw_event_data(event.raw_event_data),
        "evidence_sha256": event.evidence_sha256,
    }


def event_payload(event: Event) -> dict:
    data = serialize_event(event)
    data["timestamp"] = data["timestamp"].isoformat().replace("+00:00", "Z")
    return data


def serialize_alert(alert: ThreatAlert) -> dict:
    return {
        "id": alert.id,
        "event_id": alert.event_id,
        "alert_type": alert.alert_type,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "description": alert.description,
        "event_type": alert.event_type,
        "computer": alert.computer,
        "process": alert.process,
        "command_line": alert.command_line,
        "destination_ip": alert.destination_ip,
        "timestamp": alert.timestamp,
        "evidence_sha256": alert.evidence_sha256,
        "status": alert.status,
        "detected_at": (
            utc_datetime(alert.detected_at).isoformat().replace("+00:00", "Z")
        ),
    }


def _all_incidents(db: Session) -> tuple[int, list[dict]]:
    total_events = db.query(func.count(Event.id)).scalar() or 0

    rows = (
        db.query(Event)
        .order_by(Event.timestamp.asc(), Event.id.asc())
        .all()
    )

    return total_events, build_incidents(
        [serialize_event(row) for row in rows]
    )


@app.get("/", include_in_schema=False)
def frontend_home():
    return FileResponse(FRONTEND_DIR / "landing.html", media_type="text/html")


@app.get("/app", include_in_schema=False)
def deeptrace_app():
    return FileResponse(FRONTEND_DIR / "index.html", media_type="text/html")


@app.get("/nexsolve", include_in_schema=False)
def nexsolve_home():
    return FileResponse(FRONTEND_DIR / "nexsolve.html", media_type="text/html")


@app.get("/deeptrace", include_in_schema=False)
def deeptrace_page():
    return RedirectResponse(url="/#deeptrace", status_code=307)


@app.get("/api/health", response_model=HealthResponse, tags=["system"])
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        database_status = "operational"
        status = "operational"
    except Exception:
        database_status = "unavailable"
        status = "degraded"

    return {
        "project": "DEEPTRACE + NEXSOLVE",
        "status": status,
        "database": database_status,
        "engines": {
            "deeptrace": "operational",
            "nexsolve": "operational",
            "detection": "operational",
        },
        "api_version": API_VERSION,
    }


@app.post("/events", response_model=EventReceipt, status_code=201, tags=["events"])
@app.post("/api/events", response_model=EventReceipt, status_code=201, tags=["events"])
def receive_event(event: EventCreate, db: Session = Depends(get_db)):
    source = event.source.strip()
    event_type = event.event_type.strip()
    message = event.message.strip()

    if not source or not event_type or not message:
        raise HTTPException(
            status_code=422,
            detail="Source, event type, and message cannot be blank.",
        )

    severity = event.severity.strip().upper()

    if severity not in SEVERITY_WEIGHTS:
        raise HTTPException(
            status_code=422,
            detail=f"Severity must be one of: {', '.join(SEVERITY_WEIGHTS)}.",
        )

    raw_data = event.raw_event_data
    raw_json = canonical_json(raw_data) if raw_data is not None else None
    evidence_hash = calculate_evidence_hash(raw_data)

    occurred_at = (
        utc_datetime(event.timestamp)
        if event.timestamp
        else datetime.now(timezone.utc)
    )

    new_event = Event(
        source=source,
        event_type=event_type,
        severity=severity,
        message=message,
        source_ip=event.source_ip.strip() if event.source_ip else None,
        destination_ip=(
            event.destination_ip.strip()
            if event.destination_ip else None
        ),
        timestamp=occurred_at,
        sysmon_event_id=event.sysmon_event_id,
        sysmon_record_id=event.sysmon_record_id,
        process_id=event.process_id,
        parent_process_id=event.parent_process_id,
        user=event.user,
        image=event.image,
        command_line=event.command_line,
        parent_image=event.parent_image,
        destination_port=event.destination_port,
        protocol=event.protocol,
        query_name=event.query_name,
        target_filename=event.target_filename,
        raw_event_data=raw_json,
        evidence_sha256=evidence_hash,
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    # Run the detection engine against the newly stored event.
    generated_alerts = 0

    try:
        detected = analyze_event(serialize_event(new_event))

        for alert_data in detected:
            # Avoid duplicate alerts for the same event and detection rule.
            duplicate = (
                db.query(ThreatAlert)
                .filter(
                    ThreatAlert.event_id == new_event.id,
                    ThreatAlert.alert_type == alert_data["alert_type"],
                )
                .first()
            )

            if duplicate:
                continue

            detected_at = datetime.now(timezone.utc)

            alert = ThreatAlert(
                event_id=new_event.id,
                alert_type=alert_data["alert_type"],
                severity=alert_data["severity"],
                risk_score=alert_data["risk_score"],
                description=alert_data["description"],
                event_type=alert_data.get("event_type"),
                computer=alert_data.get("computer"),
                process=alert_data.get("process"),
                command_line=alert_data.get("command_line"),
                destination_ip=alert_data.get("destination_ip"),
                timestamp=str(alert_data.get("timestamp") or ""),
                evidence_sha256=alert_data.get("evidence_sha256"),
                status="OPEN",
                detected_at=detected_at,
            )

            db.add(alert)
            generated_alerts += 1

        if generated_alerts:
            db.commit()

        logger.info(
            "Event %s stored; %s alert(s) generated.",
            new_event.id,
            generated_alerts,
        )

    except Exception:
        db.rollback()
        logger.exception(
            "Threat detection failed for event %s",
            new_event.id,
        )

    return {
        "status": "stored",
        "event_id": new_event.id,
        "timestamp": utc_datetime(new_event.timestamp),
    }


@app.get("/events", response_model=EventPage, tags=["events"])
@app.get("/api/events", response_model=EventPage, tags=["events"])
def get_events(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    source: str | None = None,
    severity: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    db: Session = Depends(get_db),
):
    if since and until and utc_datetime(since) > utc_datetime(until):
        raise HTTPException(
            status_code=422,
            detail="'since' must be earlier than 'until'.",
        )

    query = db.query(Event)

    if source:
        query = query.filter(Event.source.ilike(f"%{source.strip()}%"))

    if severity:
        normalized = severity.strip().upper()
        if normalized not in SEVERITY_WEIGHTS:
            raise HTTPException(
                status_code=422,
                detail="Unknown severity filter.",
            )
        query = query.filter(Event.severity == normalized)

    if since:
        query = query.filter(Event.timestamp >= utc_datetime(since))

    if until:
        query = query.filter(Event.timestamp <= utc_datetime(until))

    total = query.count()

    rows = (
        query.order_by(Event.timestamp.desc(), Event.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "items": [event_payload(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@app.get("/events/{event_id}", response_model=EventOut, tags=["events"])
@app.get("/api/events/{event_id}", response_model=EventOut, tags=["events"])
def get_event(event_id: int, db: Session = Depends(get_db)):
    event = db.query(Event).filter(Event.id == event_id).first()

    if event is None:
        raise HTTPException(status_code=404, detail="Event not found.")

    return event_payload(event)


# ---------------- THREAT ALERT API ----------------

@app.get("/deeptrace/alerts", tags=["deeptrace"])
@app.get("/api/deeptrace/alerts", tags=["deeptrace"])
def get_deeptrace_alerts(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    severity: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
):
    query = db.query(ThreatAlert)

    if severity:
        normalized = severity.strip().upper()

        if normalized not in SEVERITY_WEIGHTS:
            raise HTTPException(
                status_code=422,
                detail="Unknown severity filter.",
            )

        query = query.filter(ThreatAlert.severity == normalized)

    if status:
        query = query.filter(
            ThreatAlert.status == status.strip().upper()
        )

    total = query.count()

    alerts = (
        query.order_by(
            ThreatAlert.detected_at.desc(),
            ThreatAlert.id.desc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "engine": "DeepTrace Detection Engine",
        "total_alerts": total,
        "limit": limit,
        "offset": offset,
        "alerts": [serialize_alert(alert) for alert in alerts],
    }


@app.post("/api/deeptrace/reanalyze", tags=["deeptrace"])
def reanalyze_historical_events(db: Session = Depends(get_db)):
    """
    Run the current detection rules against previously collected events.
    Existing alerts are preserved and duplicate alerts are skipped.
    """

    supported_types = [
        "PROCESS_CREATE",
        "NETWORK_CONNECTION",
        "DNS_QUERY",
    ]

    events = (
        db.query(Event)
        .filter(Event.event_type.in_(supported_types))
        .order_by(Event.id.asc())
        .all()
    )

    existing_alerts = (
        db.query(ThreatAlert.event_id, ThreatAlert.alert_type)
        .all()
    )

    existing_keys = set(existing_alerts)

    scanned_events = 0
    matched_events = 0
    generated_alerts = 0
    skipped_duplicates = 0

    try:
        for event in events:
            scanned_events += 1

            detected = analyze_event(serialize_event(event))

            if detected:
                matched_events += 1

            for alert_data in detected:
                alert_key = (
                    event.id,
                    alert_data["alert_type"],
                )

                if alert_key in existing_keys:
                    skipped_duplicates += 1
                    continue

                alert = ThreatAlert(
                    event_id=event.id,
                    alert_type=alert_data["alert_type"],
                    severity=alert_data["severity"],
                    risk_score=alert_data["risk_score"],
                    description=alert_data["description"],
                    event_type=alert_data.get("event_type"),
                    computer=alert_data.get("computer"),
                    process=alert_data.get("process"),
                    command_line=alert_data.get("command_line"),
                    destination_ip=alert_data.get("destination_ip"),
                    timestamp=str(alert_data.get("timestamp") or ""),
                    evidence_sha256=alert_data.get("evidence_sha256"),
                    status="OPEN",
                    detected_at=datetime.now(timezone.utc),
                )

                db.add(alert)
                existing_keys.add(alert_key)
                generated_alerts += 1

        db.commit()

    except Exception:
        db.rollback()
        logger.exception("Historical detection failed")
        raise HTTPException(
            status_code=500,
            detail="Historical detection failed. Check backend logs.",
        )

    return {
        "engine": "DeepTrace Detection Engine",
        "status": "completed",
        "scanned_events": scanned_events,
        "matched_events": matched_events,
        "generated_alerts": generated_alerts,
        "skipped_duplicates": skipped_duplicates,
    }

@app.get("/deeptrace/alerts/{alert_id}", tags=["deeptrace"])
@app.get("/api/deeptrace/alerts/{alert_id}", tags=["deeptrace"])
def get_deeptrace_alert(
    alert_id: int,
    db: Session = Depends(get_db),
):
    alert = (
        db.query(ThreatAlert)
        .filter(ThreatAlert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")

    return serialize_alert(alert)


PCAP_OPENAPI = {
    "requestBody": {
        "required": True,
        "content": {
            "application/octet-stream": {
                "schema": {"type": "string", "format": "binary"}
            }
        },
    }
}


@app.post(
    "/nexsolve/pcap/analyze",
    response_model=PcapAnalysisResponse,
    openapi_extra=PCAP_OPENAPI,
    tags=["nexsolve"],
    summary="Analyze one Wireshark PCAP or PCAPNG capture",
)
@app.post(
    "/api/nexsolve/pcap/analyze",
    response_model=PcapAnalysisResponse,
    openapi_extra=PCAP_OPENAPI,
    tags=["nexsolve"],
    summary="Analyze one Wireshark PCAP or PCAPNG capture",
)
async def analyze_nexsolve_pcap(
    request: Request,
    filename: str = "capture.pcap",
    db: Session = Depends(get_db),
):
    safe_filename = Path(filename).name

    if Path(safe_filename).suffix.lower() not in {".pcap", ".pcapng"}:
        raise HTTPException(
            status_code=415,
            detail="Choose a .pcap or .pcapng capture file.",
        )

    content_length = request.headers.get("content-length")

    if (
        content_length
        and content_length.isdigit()
        and int(content_length) > MAX_CAPTURE_BYTES
    ):
        raise HTTPException(
            status_code=413,
            detail=f"Capture files must be {MAX_CAPTURE_MB} MB or smaller.",
        )

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_CAPTURE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Capture files must be {MAX_CAPTURE_MB} MB or smaller.",
            )
        body.extend(chunk)

    try:
        result = await run_in_threadpool(
            analyze_pcap,
            body,
            safe_filename,
        )
    except PcapError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    observed_ips = set(result.pop("observed_ips"))
    capture_start = result.pop("capture_start_epoch")
    capture_end = result.pop("capture_end_epoch")

    result["capture_start"] = (
        datetime.fromtimestamp(capture_start, timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )
    result["capture_end"] = (
        datetime.fromtimestamp(capture_end, timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )
        # Persist PCAP network flows into DeepTrace.
    pcap_events_stored = 0
    pcap_alerts_generated = 0

    for flow in result.get("top_flows", []):
        raw_data = {
            "sensor": "NexSolve PCAP Analyzer",
            "filename": safe_filename,
            "source_port": flow.get("source_port"),
            "destination_port": flow.get("destination_port"),
            "packet_count": flow.get("packet_count"),
            "byte_count": flow.get("byte_count"),
            "first_seen_epoch": flow.get("first_seen_epoch"),
            "last_seen_epoch": flow.get("last_seen_epoch"),
        }

        evidence_hash = calculate_evidence_hash(raw_data)

        duplicate = (
            db.query(Event)
            .filter(Event.evidence_sha256 == evidence_hash)
            .first()
        )

        if duplicate:
            continue

        occurred_at = datetime.fromtimestamp(
            flow["first_seen_epoch"],
            timezone.utc,
        )

        new_event = Event(
            source="NEXSOLVE_PCAP",
            event_type="NETWORK_CONNECTION",
            severity="INFO",
            message=(
                f"PCAP network flow: {flow['source_ip']} -> "
                f"{flow['destination_ip']} "
                f"({flow['protocol']}, {flow['packet_count']} packets)"
            ),
            source_ip=flow["source_ip"],
            destination_ip=flow["destination_ip"],
            timestamp=occurred_at,
            destination_port=flow["destination_port"],
            protocol=flow["protocol"],
            raw_event_data=canonical_json(raw_data),
            evidence_sha256=evidence_hash,
        )

        db.add(new_event)
        db.flush()

        try:
            detected = analyze_event(serialize_event(new_event))

            for alert_data in detected:
                alert = ThreatAlert(
                    event_id=new_event.id,
                    alert_type=alert_data["alert_type"],
                    severity=alert_data["severity"],
                    risk_score=alert_data["risk_score"],
                    description=alert_data["description"],
                    event_type=alert_data.get("event_type"),
                    computer=alert_data.get("computer"),
                    process=alert_data.get("process"),
                    command_line=alert_data.get("command_line"),
                    destination_ip=alert_data.get("destination_ip"),
                    timestamp=str(alert_data.get("timestamp") or ""),
                    evidence_sha256=alert_data.get("evidence_sha256"),
                    status="OPEN",
                    detected_at=datetime.now(timezone.utc),
                )
                db.add(alert)
                pcap_alerts_generated += 1

        except Exception:
            logger.exception("PCAP event detection failed")

        pcap_events_stored += 1

    db.commit()

    result["deeptrace_events_stored"] = pcap_events_stored
    result["deeptrace_alerts_generated"] = pcap_alerts_generated
    result["correlation_window_minutes"] = CORRELATION_WINDOW_MINUTES

    matches = []

    if observed_ips:
        start = (
            datetime.fromtimestamp(capture_start, timezone.utc)
            - timedelta(minutes=CORRELATION_WINDOW_MINUTES)
        )
        end = (
            datetime.fromtimestamp(capture_end, timezone.utc)
            + timedelta(minutes=CORRELATION_WINDOW_MINUTES)
        )

        candidates = (
            db.query(Event)
            .filter(
                or_(
                    Event.source_ip.in_(observed_ips),
                    Event.destination_ip.in_(observed_ips),
                )
            )
            .all()
        )

        for event in candidates:
            stamp = utc_datetime(event.timestamp)

            if start <= stamp <= end:
                item = event_payload(event)
                item["matched_ips"] = sorted(
                    (
                        observed_ips
                        & {
                            event.source_ip,
                            event.destination_ip,
                        }
                    ) - {None}
                )
                matches.append(item)

    matches.sort(key=lambda item: item["timestamp"])

    result["deeptrace_matches"] = matches[:50]

    reconstructed_incidents = build_incidents(matches)

    result["deeptrace_incidents"] = reconstructed_incidents[:50]

    highest_risk_incident = max(
        reconstructed_incidents,
        key=lambda item: item.get(
            "risk_score",
            item.get("score", 0),
        ),
        default=None,
    )

    result["unified_intelligence"] = {
        "correlation_status": (
            "CORRELATED" if matches else "NO_CROSS_ENGINE_MATCH"
        ),
        "matched_event_count": len(matches),
        "reconstructed_incident_count": len(reconstructed_incidents),
        "highest_deeptrace_risk": highest_risk_incident,
        "network_risk_direction": result.get(
            "risk_direction",
            "UNKNOWN",
        ),
        "network_forecast_confidence": result.get(
            "forecast_confidence",
            "UNKNOWN",
        ),
        "correlation_basis": (
            "Shared IP indicators within the configured time window."
        ),
        "interpretation": (
            "Network observations overlap with endpoint evidence. "
            "This is an investigation lead, not proof of an attack."
            if matches
            else "No matching endpoint evidence was found for this capture."
        ),
    }

    return result


@app.get("/deeptrace/health", tags=["deeptrace"])
@app.get("/api/deeptrace/health", tags=["deeptrace"])
def deeptrace_health():
    return {
        "engine": "DeepTrace",
        "status": "operational",
        "correlation_window_minutes": CORRELATION_WINDOW_MINUTES,
        "capabilities": [
            "Shared event ingestion",
            "Structured Sysmon evidence",
            "Process and parent-process correlation",
            "IP and time-based correlation",
            "Chronological evidence timeline",
            "SHA-256 evidence integrity hashes",
            "Explainable heuristic risk scoring",
            "Automatic event threat detection",
            "Persistent threat alert storage",
        ],
    }


@app.get(
    "/deeptrace/incidents",
    response_model=IncidentPage,
    tags=["deeptrace"],
)
@app.get(
    "/api/deeptrace/incidents",
    response_model=IncidentPage,
    tags=["deeptrace"],
)
def get_deeptrace_incidents(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
):
    total_events, incidents = _all_incidents(db)

    return {
        "engine": "DeepTrace",
        "total_events": total_events,
        "total_incidents": len(incidents),
        "incidents": incidents[offset:offset + limit],
    }


@app.get("/deeptrace/incidents/{incident_id}", tags=["deeptrace"])
@app.get("/api/deeptrace/incidents/{incident_id}", tags=["deeptrace"])
def get_deeptrace_incident(
    incident_id: str,
    db: Session = Depends(get_db),
):
    _total_events, incidents = _all_incidents(db)

    for incident in incidents:
        if incident["incident_id"] == incident_id:
            return incident

    raise HTTPException(status_code=404, detail="Incident not found.")


@app.get("/nexsolve/health", tags=["nexsolve"])
@app.get("/api/nexsolve/health", tags=["nexsolve"])
def nexsolve_health():
    return {
        "engine": "NexSolve",
        "status": "operational",
        "input_formats": ["pcap", "pcapng"],
        "maximum_capture_bytes": MAX_CAPTURE_BYTES,
        "maximum_capture_mb": MAX_CAPTURE_MB,
        "maximum_capture_packets": MAX_CAPTURE_PACKETS,
        "analysis": (
            "Traffic-volume and behaviour trend heuristic; "
            "not a validated attack predictor."
        ),
    }
from fastapi.responses import FileResponse

@app.get('/landing', include_in_schema=False)
async def landing_page():
    return FileResponse(FRONTEND_DIR / 'landing.html')
