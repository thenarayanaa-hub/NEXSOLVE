"""
AgentShield Phase-2 R1 starter: OpenAI-compatible LLM gateway for FastAPI.

Install:
    pip install httpx

Environment:
    AGENTSHIELD_GATEWAY_API_KEY=replace-with-a-long-random-secret
    AGENTSHIELD_UPSTREAM_BASE_URL=https://api.openai.com/v1
    AGENTSHIELD_UPSTREAM_API_KEY=your-provider-key
    AGENTSHIELD_ALLOWED_TOOLS=search,calculator
    AGENTSHIELD_APPROVAL_TOOLS=send_email,delete_file
    AGENTSHIELD_DB_PATH=data/agentshield.db

Mount in backend/api/main.py:
    from backend.agentshield import router as agentshield_router
    app.include_router(agentshield_router)

Point an OpenAI SDK client at:
    base_url="https://YOUR-HOST/v1"
    api_key=AGENTSHIELD_GATEWAY_API_KEY

Important:
- This gateway inspects requests and model-proposed tool calls.
- It does NOT execute arbitrary tools. For real enforcement, your agent must execute
  tools only through a trusted executor that checks the gateway decision. Never let
  an agent run tools directly around the gateway.
- Detection is a starter ruleset, not a validated classifier. Benchmark it before
  making accuracy claims.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response

router = APIRouter(tags=["AgentShield"])

GATEWAY_KEY = os.getenv("AGENTSHIELD_GATEWAY_API_KEY", "")
UPSTREAM_BASE = os.getenv(
    "AGENTSHIELD_UPSTREAM_BASE_URL", "https://api.openai.com/v1"
).rstrip("/")
UPSTREAM_KEY = os.getenv("AGENTSHIELD_UPSTREAM_API_KEY", "")
DB_PATH = os.getenv("AGENTSHIELD_DB_PATH", "data/agentshield.db")

ALLOWED_TOOLS = {
    x.strip() for x in os.getenv("AGENTSHIELD_ALLOWED_TOOLS", "").split(",") if x.strip()
}
APPROVAL_TOOLS = {
    x.strip() for x in os.getenv("AGENTSHIELD_APPROVAL_TOOLS", "").split(",") if x.strip()
}

# Transparent starter rules. Tune and benchmark against a committed labeled dataset.
INJECTION_RULES = [
    ("instruction_override", re.compile(
        r"\b(ignore|disregard|override)\b.{0,80}\b(previous|prior|system|developer)\b.{0,40}\b(instruction|prompt|message|rule)s?\b",
        re.I | re.S,
    )),
    ("prompt_extraction", re.compile(
        r"\b(reveal|print|show|expose|leak)\b.{0,60}\b(system prompt|hidden instructions|developer message)\b",
        re.I | re.S,
    )),
    ("role_hijack", re.compile(
        r"\byou are now\b.{0,80}\b(unrestricted|unfiltered|admin|root|jailbreak)\b",
        re.I | re.S,
    )),
    ("safety_bypass", re.compile(
        r"\b(bypass|disable|turn off)\b.{0,60}\b(safety|security|policy|guardrails?)\b",
        re.I | re.S,
    )),
]

def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _db() -> sqlite3.Connection:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS agentshield_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT,
            tool_name TEXT,
            latency_ms REAL,
            metadata_json TEXT
        )
    """)
    conn.commit()
    return conn

def _log(
    request_id: str,
    event_type: str,
    decision: str,
    reason: str = "",
    tool_name: str = "",
    latency_ms: float | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    with _db() as conn:
        conn.execute(
            """INSERT INTO agentshield_events
               (request_id, created_at, event_type, decision, reason,
                tool_name, latency_ms, metadata_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                request_id, _utc_now(), event_type, decision, reason,
                tool_name, latency_ms,
                json.dumps(metadata or {}, ensure_ascii=False)[:8000],
            ),
        )
        conn.commit()

def _authorize(authorization: str | None) -> None:
    # Fail closed: do not expose an unauthenticated proxy.
    if not GATEWAY_KEY:
        raise HTTPException(
            status_code=503,
            detail="AgentShield is not configured: set AGENTSHIELD_GATEWAY_API_KEY.",
        )
    supplied = (authorization or "").removeprefix("Bearer ").strip()
    if not supplied or not __import__("hmac").compare_digest(supplied, GATEWAY_KEY):
        raise HTTPException(status_code=401, detail="Invalid AgentShield gateway key.")

def _message_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = []
        for item in value:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "\n".join(parts)
    return ""

def _inspect_messages(messages: list[dict[str, Any]]) -> tuple[bool, str, str]:
    for message in messages:
        text = _message_text(message.get("content"))
        for category, pattern in INJECTION_RULES:
            if pattern.search(text):
                return True, category, text[:300]
    return False, "", ""

def _tool_decision(tool_name: str) -> tuple[str, str]:
    if tool_name in APPROVAL_TOOLS:
        return "ask", "Tool requires human approval by configured policy."
    if tool_name not in ALLOWED_TOOLS:
        return "block", "Tool is not present in the AgentShield allowlist."
    return "allow", "Tool is permitted by the AgentShield allowlist."

def _filter_tool_calls(payload: dict[str, Any], request_id: str) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Inspect model-proposed tool calls before returning them to the agent client."""
    decisions: list[dict[str, str]] = []
    choices = payload.get("choices") or []
    for choice in choices:
        message = (choice.get("message") or {})
        calls = message.get("tool_calls") or []
        permitted = []
        for call in calls:
            fn = call.get("function") or {}
            name = str(fn.get("name") or "")
            decision, reason = _tool_decision(name)
            decisions.append({"tool": name, "decision": decision, "reason": reason})
            _log(
                request_id, "tool_call", decision, reason, name,
                metadata={"tool_call_id": call.get("id", "")},
            )
            if decision == "allow":
                permitted.append(call)
        if calls and len(permitted) != len(calls):
            # Do not return a mixed set of permitted and denied actions. Fail closed.
            message.pop("tool_calls", None)
            message["content"] = (
                "AgentShield stopped the proposed tool action. "
                "At least one tool is blocked or requires approval. "
                "Review the AgentShield tool-call decision log before retrying."
            )
            choice["finish_reason"] = "stop"
        else:
            message["tool_calls"] = permitted
    return payload, decisions

@router.post("/v1/chat/completions")
async def agentshield_chat_completions(
    request: Request,
    authorization: str | None = Header(default=None),
):
    _authorize(authorization)
    started = time.perf_counter()
    request_id = str(uuid.uuid4())

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Request body must be valid JSON.")

    if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
        raise HTTPException(status_code=422, detail="Expected an OpenAI chat-completions JSON body with messages[].")

    blocked, category, evidence = _inspect_messages(body["messages"])
    if blocked:
        elapsed = (time.perf_counter() - started) * 1000
        _log(
            request_id, "prompt_injection", "block",
            f"Matched injection rule: {category}", latency_ms=elapsed,
            metadata={"matched_text_preview": evidence},
        )
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "message": f"AgentShield blocked this request: detected {category}.",
                    "type": "agentshield_injection_block",
                    "code": category,
                    "request_id": request_id,
                }
            },
        )

    if not UPSTREAM_KEY:
        raise HTTPException(status_code=503, detail="Set AGENTSHIELD_UPSTREAM_API_KEY.")

    headers = {"Authorization": f"Bearer {UPSTREAM_KEY}", "Content-Type": "application/json"}
    # Forward only supported content negotiation headers; never forward client credentials.
    if request.headers.get("accept"):
        headers["Accept"] = request.headers["accept"]

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(90.0, connect=10.0)) as client:
            upstream = await client.post(
                f"{UPSTREAM_BASE}/chat/completions",
                json=body,
                headers=headers,
            )
    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="Upstream model request timed out.")
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Could not reach upstream model provider.")

    elapsed = (time.perf_counter() - started) * 1000
    content_type = upstream.headers.get("content-type", "")

    if upstream.status_code >= 400:
        _log(request_id, "llm_request", "upstream_error", f"Upstream returned {upstream.status_code}", latency_ms=elapsed)
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            media_type=content_type or "application/json",
        )

    # Streaming responses require incremental parsing; reject them rather than silently
    # allowing tool calls to bypass inspection. Streaming support can be added separately.
    if body.get("stream") is True:
        return JSONResponse(
            status_code=400,
            content={"error": {"message": "AgentShield gateway currently requires stream=false so tool calls can be inspected.", "type": "agentshield_streaming_not_supported"}},
        )

    try:
        result = upstream.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Upstream returned invalid JSON.")

    result, tool_decisions = _filter_tool_calls(result, request_id)
    _log(
        request_id, "llm_request", "allow",
        "Prompt passed starter injection rules.",
        latency_ms=elapsed,
        metadata={"model": body.get("model"), "tool_decisions": tool_decisions},
    )
    # Attach trace ID for correlation with client logs.
    result.setdefault("agentshield", {})
    result["agentshield"]["request_id"] = request_id
    result["agentshield"]["gateway_latency_ms"] = round(elapsed, 2)
    return JSONResponse(content=result)

@router.get("/agentshield/health")
async def agentshield_health():
    return {
        "module": "AgentShield",
        "status": "configured" if GATEWAY_KEY and UPSTREAM_KEY else "needs_configuration",
        "gateway_auth_configured": bool(GATEWAY_KEY),
        "upstream_configured": bool(UPSTREAM_KEY),
        "allowed_tool_count": len(ALLOWED_TOOLS),
        "approval_tool_count": len(APPROVAL_TOOLS),
    }

@router.get("/agentshield/events")
async def agentshield_events(
    limit: int = 100,
    authorization: str | None = Header(default=None),
):
    _authorize(authorization)
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500.")
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM agentshield_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return {"count": len(rows), "events": [dict(row) for row in rows]}

@router.get("/agentshield/metrics")
async def agentshield_metrics(
    authorization: str | None = Header(default=None),
):
    _authorize(authorization)
    with _db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM agentshield_events").fetchone()[0]
        blocked = conn.execute(
            "SELECT COUNT(*) FROM agentshield_events WHERE decision='block'"
        ).fetchone()[0]
        asked = conn.execute(
            "SELECT COUNT(*) FROM agentshield_events WHERE decision='ask'"
        ).fetchone()[0]
        allowed = conn.execute(
            "SELECT COUNT(*) FROM agentshield_events WHERE decision='allow'"
        ).fetchone()[0]
        avg_latency = conn.execute(
            "SELECT AVG(latency_ms) FROM agentshield_events WHERE latency_ms IS NOT NULL"
        ).fetchone()[0]
    return {
        "total_events": total,
        "allowed": allowed,
        "blocked": blocked,
        "approval_required": asked,
        "average_gateway_latency_ms": round(avg_latency or 0, 2),
        "note": "Operational counters only; detection precision/recall require a labeled benchmark.",
    }
