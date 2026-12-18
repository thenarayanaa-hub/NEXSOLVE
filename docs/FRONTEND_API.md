# DeepTrace + NexSolve API contract

Start the backend from the project root:

```powershell
python -m uvicorn backend.api.main:app --reload
```

Interactive API reference: `http://127.0.0.1:8000/api/docs`.

The API accepts local frontend requests from development servers on ports `5173` and `3000` (`localhost` and `127.0.0.1`). Existing unprefixed routes remain available for the current page; new frontend code should use the `/api` routes below.

## System

- `GET /api/health` — project, database, and engine status.
- `GET /api/deeptrace/health` — DeepTrace capabilities and status.
- `GET /api/nexsolve/health` — accepted capture formats and analysis status.

## Shared events

- `POST /api/events` — store an event. Returns HTTP 201 and its ID.
- `GET /api/events?limit=100&offset=0` — paginated events. Optional filters: `source`, `severity`, `since`, and `until` (ISO 8601 timestamps).
- `GET /api/events/{event_id}` — one event.

Example event body:

```json
{
  "source": "Windows Security",
  "event_type": "Windows logon failed",
  "severity": "MEDIUM",
  "message": "Example event for local development",
  "source_ip": "192.0.2.25",
  "destination_ip": null,
  "timestamp": "2026-12-11T01:18:26Z"
}
```

`timestamp` is optional. If provided, it is the time the source event occurred and is used for correlation with PCAP capture times. If omitted, the API uses the current UTC time.

## DeepTrace

- `GET /api/deeptrace/incidents?limit=100&offset=0` — correlated incidents and their event timelines.
- `GET /api/deeptrace/incidents/{incident_id}` — one incident, such as `INC-42`.

Events are connected when they share an IP address and occur within the configured 10-minute correlation window. Risk scores are explainable heuristics; an INFO-only group does not become high risk just because it contains many records.

## NexSolve

- `POST /api/nexsolve/pcap/analyze?filename=capture.pcap` — analyze a PCAP or PCAPNG capture up to 256 MB.

Send the raw file bytes with `Content-Type: application/octet-stream` (not JSON or multipart form data). Files are capped at 256 MB, 500,000 packets, and 100,000 tracked flows. The response includes packet and flow summaries, a 24-window time series, `risk_direction`, `score_change`, up to five heuristic forecast points, and possible DeepTrace matches by IP and time.

The PCAP direction and forecast are exploratory traffic-pattern heuristics, not validated attack predictions. The response reports insufficient data when the capture is too short or sparse.
