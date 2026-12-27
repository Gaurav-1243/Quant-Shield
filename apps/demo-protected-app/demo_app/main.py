"""A deliberately simple protected application.

It stands in for a business service (document portal, finance API, analytics API)
that sits behind the QuantShield Gateway. It performs no authorization of its own:
the gateway is the policy enforcement point, which is exactly the deployment model
QuantShield targets.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

app = FastAPI(title="QuantShield Demo Protected App", version="0.9.0")

CONTENT: dict[str, dict[str, Any]] = {
    "/docs/handbook": {
        "title": "Employee Handbook",
        "classification": "internal",
        "body": "Welcome to the QuantShield demo organisation. This document is protected by AccessGuard policy.",
        "records": 42,
    },
    "/docs/finance-policy": {
        "title": "Finance Policy",
        "classification": "internal",
        "body": "Expense approval thresholds, segregation of duties and reporting deadlines.",
        "records": 17,
    },
    "/finance/quarterly-report": {
        "title": "Q4 Quarterly Financial Report",
        "classification": "confidential",
        "body": "Revenue, cost and margin figures for the closed quarter.",
        "records": 3,
    },
    "/analytics/security-metrics": {
        "title": "Security Metrics",
        "classification": "restricted",
        "body": "Mean time to detect, policy denial counts, patch compliance and recovery drill results.",
        "records": 128,
    },
    "/audit/export": {
        "title": "Audit Export",
        "classification": "restricted",
        "body": "Signed audit evidence bundle for external assessors.",
        "records": 500,
    },
    "/demo/hello": {
        "title": "Public demo endpoint",
        "classification": "public",
        "body": "This endpoint demonstrates the gateway allow path for authenticated identities.",
        "records": 1,
    },
}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "demo-protected-app"}


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    links = "".join(f"<li><a href='{path}'>{path}</a></li>" for path in CONTENT)
    return f"""<!doctype html>
<html><head><title>QuantShield Demo Protected App</title>
<style>body{{font-family:system-ui;margin:40px;background:#0b1220;color:#dbe4f0}}a{{color:#4ade80}}</style>
</head><body><h1>Protected application</h1>
<p>Requests reach this service only after the QuantShield Gateway authorized them.</p>
<p>Each resource has a distinct classification: <em>internal</em>, <em>confidential</em>, <em>restricted</em>.</p>
<ul>{links}</ul></body></html>"""


@app.get("/{path:path}")
def protected(path: str, request: Request) -> Any:
    resource = "/" + path
    payload = CONTENT.get(resource)
    if payload is None:
        return {"error": "not found", "path": resource}
    decision = request.headers.get("x-qs-decision", "unknown")
    return {
        **payload,
        "resource": resource,
        "served_at": datetime.now(UTC).isoformat(),
        "gateway_decision": decision,
        "note": "The application does not authorize; the gateway does.",
    }
