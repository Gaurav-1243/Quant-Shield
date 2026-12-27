"""QuantShield Gateway: an enforcing reverse proxy in front of protected services.

Enforcement order for every request:

1. per-source rate limit (in-process sliding window);
2. resolve the protected resource for the path (default deny for unknown routes);
3. ask the control plane for an AccessGuard decision over a signed channel;
4. enforce the decision (ALLOW / DENY / STEP_UP / RESTRICT / QUARANTINE);
5. proxy only permitted requests to the upstream application.

If the control plane cannot be reached the gateway fails closed (503).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from .client import ControlPlaneClient, ControlPlaneError
from .config import GatewaySettings
from .enforcement import (
    action_for_method,
    fail_closed_outcome,
    outcome_from_decision,
    rate_limits,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("quantshield.gateway")

settings = GatewaySettings()
client = ControlPlaneClient(
    settings.control_plane_url, settings.gateway_id, settings.api_key, timeout=settings.control_plane_timeout_seconds
)
stats = {"served": 0, "denied": 0, "started_at": time.time()}


async def _heartbeat_loop() -> None:
    """Keep the control plane's view of this node fresh (health + counters)."""
    while True:
        try:
            await client.heartbeat(list(settings.route_map), stats["served"], stats["denied"])
        except ControlPlaneError as exc:
            logger.warning("heartbeat failed: %s", exc)
        except asyncio.CancelledError:  # pragma: no cover - shutdown path
            raise
        await asyncio.sleep(settings.heartbeat_interval_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI):
    heartbeat_task: asyncio.Task[None] | None = None
    if not settings.api_key:
        logger.error("QS_GW_API_KEY is not set: every authorization call will fail closed")
    else:
        try:
            await client.heartbeat(list(settings.route_map), 0, 0)
            logger.info("gateway %s registered with the control plane", settings.gateway_id)
        except ControlPlaneError as exc:
            logger.warning("control plane heartbeat failed at startup: %s", exc)
        heartbeat_task = asyncio.create_task(_heartbeat_loop(), name="qs-gateway-heartbeat")
    try:
        yield
    finally:
        if heartbeat_task is not None:
            heartbeat_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat_task
        await client.aclose()


app = FastAPI(
    title="QuantShield Gateway",
    version="0.9.0",
    description="Zero Trust enforcement point for protected applications and APIs.",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=r"https://([a-z0-9-]+\.)*(e2b\.app|e2b\.dev)",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-QS-Decision", "X-QS-Restricted", "X-QS-Step-Up", "X-QS-Fail-Closed"],
)


def _resource_for(path: str) -> str | None:
    if path in settings.route_map:
        return settings.route_map[path]
    if path.startswith("/proxy/"):
        remainder = path[len("/proxy/") :]
        for prefix, resource in settings.route_map.items():
            if prefix.strip("/") == remainder.strip("/"):
                return resource
        return f"demo/{remainder.strip('/')}" if remainder else None
    return None


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def _report(event_type: str, message: str, metadata: dict[str, Any], severity: str = "info") -> None:
    try:
        await client.report_event(
            {
                "event_type": event_type,
                "severity": severity,
                "source": f"gateway:{settings.gateway_id}",
                "message": message,
                "gateway_id": settings.gateway_id,
                "metadata": metadata,
            }
        )
    except ControlPlaneError:
        logger.warning("could not report gateway event: %s", message)


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "quantshield-gateway",
        "gateway_id": settings.gateway_id,
        "version": settings.version,
        "fail_closed": settings.fail_closed,
        "routes": list(settings.route_map),
        "uptime_seconds": round(time.time() - stats["started_at"], 1),
        "requests_served": stats["served"],
        "requests_denied": stats["denied"],
        "control_plane": settings.control_plane_url,
    }


LANDING_CSP = "frame-ancestors 'self' https://*.e2b.app https://*.e2b.dev"


def _console_url(request: Request) -> str:
    """Best-effort link to the control-plane console for this environment."""
    host = request.headers.get("host", "")
    if host.startswith("8080-"):
        return f"{request.url.scheme}://8000-{host[len('8080-') :]}"
    return settings.control_plane_url.rstrip("/")


def _landing_html(request: Request) -> str:
    rows = "".join(
        f'<tr><td><a href="{route}">{route}</a></td><td class="mono">{resource}</td></tr>'
        for route, resource in settings.route_map.items()
    )
    uptime = round(time.time() - stats["started_at"], 1)
    state = "fail-closed" if settings.fail_closed else "fail-open (not recommended)"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>QuantShield Gateway · {settings.gateway_id}</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin: 0; padding: 2rem; background: #0b1120; color: #e6edf7;
         font-family: "Inter", "Segoe UI", system-ui, sans-serif; }}
  h1 {{ font-size: 1.4rem; margin: 0 0 .2rem; }}
  p.lead {{ color: #93a6c2; margin-top: 0; }}
  .grid {{ display: grid; gap: .8rem; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); margin: 1.4rem 0; }}
  .card {{ background: #141f36; border: 1px solid #2b3b5c; border-radius: 12px; padding: .8rem 1rem; }}
  .k {{ color: #93a6c2; font-size: .72rem; text-transform: uppercase; letter-spacing: .05em; }}
  .v {{ font-size: 1.2rem; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .85rem; }}
  th {{ text-align: left; color: #93a6c2; font-size: .72rem; text-transform: uppercase;
        letter-spacing: .04em; padding: .4rem .5rem; border-bottom: 1px solid #2b3b5c; }}
  td {{ padding: .45rem .5rem; border-bottom: 1px solid #1d2942; }}
  a {{ color: #4ea8ff; }}
  .mono {{ font-family: "JetBrains Mono", ui-monospace, monospace; font-size: .82em; }}
  .note {{ background: #101a2d; border: 1px solid #2b3b5c; border-radius: 12px; padding: 1rem; margin-top: 1.4rem; }}
  code {{ background: #0b1120; padding: .1rem .3rem; border-radius: 4px; }}
</style>
</head>
<body>
  <h1>QuantShield Gateway</h1>
  <p class="lead">Enforcement point <span class="mono">{settings.gateway_id}</span> · every request needs a signed
     AccessGuard decision from the control plane; if the control plane cannot be reached the gateway returns 503
     ({state}).</p>

  <div class="grid">
    <div class="card"><div class="k">Version</div><div class="v">{settings.version}</div></div>
    <div class="card"><div class="k">Uptime</div><div class="v">{uptime}s</div></div>
    <div class="card"><div class="k">Served</div><div class="v">{stats["served"]}</div></div>
    <div class="card"><div class="k">Denied</div><div class="v">{stats["denied"]}</div></div>
  </div>

  <table>
    <thead><tr><th>Protected route</th><th>Resource identifier</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>

  <div class="note">
    <p><strong>These links are live.</strong> Without a valid session every request is answered with
       <code>403 DENY</code> (that is the enforcement working, not an error).</p>
    <p class="mono">X-QS-Session-Token: &lt;session token&gt;<br />X-QS-Device-Id: &lt;registered device uid&gt;</p>
    <p>Sign in to the operations console to obtain a session, inspect decisions and manage policies:
       <a href="{_console_url(request)}">open the console</a>.</p>
    <p class="mono">/health · /status · /authorize (POST, JSON body)</p>
  </div>
</body>
</html>"""


@app.get("/", include_in_schema=False)
def landing(request: Request) -> Response:
    """Public status page for this enforcement point (no proxying, no secrets)."""
    return Response(
        content=_landing_html(request),
        media_type="text/html",
        headers={
            "Content-Security-Policy": LANDING_CSP,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


@app.get("/status")
def status() -> dict[str, Any]:
    return {"gateway": health(), "enforcement": "signed control-plane decision per request"}


@app.post("/authorize")
async def authorize(request: Request) -> Response:
    """Explicit authorization probe (no proxying) used by the dashboard and demo."""
    body = await request.json()
    return await _authorize(request, body.get("resource", ""), body.get("action", "read"), proxy=False)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"])
async def enforce_and_proxy(path: str, request: Request) -> Response:
    normalized = "/" + path
    resource = _resource_for(normalized)
    action = action_for_method(request.method)
    return await _authorize(request, resource or f"unknown{normalized}", action, proxy=True, path=normalized)


async def _authorize(
    request: Request,
    resource: str,
    action: str,
    *,
    proxy: bool,
    path: str | None = None,
) -> Response:
    source = _client_ip(request)
    if not rate_limits.allow(f"ip:{source}", settings.rate_limit_per_minute):
        stats["denied"] += 1
        return JSONResponse(
            status_code=429,
            content={"decision": "DENY", "message": "rate limit exceeded for this source", "reasons": ["gateway rate limit"]},
            headers={"X-QS-Decision": "DENY", "Retry-After": "60"},
        )

    session_token = request.headers.get("x-qs-session-token")
    device_uid = request.headers.get("x-qs-device-id")
    if session_token and not rate_limits.allow(f"session:{session_token[:24]}", settings.rate_limit_per_session):
        stats["denied"] += 1
        return JSONResponse(
            status_code=429,
            content={"decision": "DENY", "message": "session rate limit exceeded"},
            headers={"X-QS-Decision": "DENY", "Retry-After": "60"},
        )

    if path is not None and resource.startswith("unknown"):
        stats["denied"] += 1
        return JSONResponse(
            status_code=404,
            content={"decision": "DENY", "message": "no protected route matches this path", "resource": resource},
            headers={"X-QS-Decision": "DENY"},
        )

    if not settings.api_key:
        outcome = fail_closed_outcome(resource=resource, action=action, error="gateway is not enrolled")
        return _render(outcome, None)

    try:
        decided = await client.decide(
            session_token=session_token,
            device_uid=device_uid,
            resource=resource,
            action=action,
            ip_address=source,
        )
    except ControlPlaneError as exc:
        # Fail closed by default; a deployment can only change this deliberately.
        outcome = fail_closed_outcome(resource=resource, action=action, error=str(exc))
        await _report(
            "gateway.error",
            f"authorization unavailable for {resource}: {exc}",
            {"resource": resource, "action": action, "fail_closed": settings.fail_closed},
            severity="high",
        )
        return _render(outcome, None)

    outcome = outcome_from_decision(decided, resource=resource, action=action)
    if not proxy:
        return _render(outcome, None)

    if not outcome.allowed:
        stats["denied"] += 1
        return _render(outcome, None)

    assert path is not None
    upstream_path = path
    try:
        async with httpx.AsyncClient(base_url=settings.upstream_url, timeout=10.0) as upstream:
            upstream_response = await upstream.request(
                request.method,
                upstream_path,
                content=await request.body(),
                headers={
                    k: v
                    for k, v in request.headers.items()
                    if k.lower() in ("content-type", "accept", "authorization")
                },
            )
    except httpx.HTTPError as exc:
        await _report(
            "gateway.error",
            f"upstream request failed for {resource}",
            {"resource": resource, "error": str(exc)},
            severity="medium",
        )
        return JSONResponse(
            status_code=502,
            content={"decision": outcome.decision, "message": "upstream service unavailable", "detail": str(exc)},
            headers={"X-QS-Decision": outcome.decision},
        )

    stats["served"] += 1
    headers = {
        "X-QS-Decision": outcome.decision,
        "X-QS-Decision-Id": outcome.decision_id or "",
        **outcome.headers,
    }
    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        media_type=upstream_response.headers.get("content-type", "application/json"),
        headers=headers,
    )


def _render(outcome, body: Any) -> JSONResponse:
    content = body or {
        "decision": outcome.decision,
        "allowed": outcome.allowed,
        "message": outcome.message,
        "resource": outcome.resource,
        "action": outcome.action,
        "reasons": outcome.reasons,
        "obligations": outcome.obligations,
        "risk_score": outcome.risk_score,
        "decision_id": outcome.decision_id,
    }
    headers = {"X-QS-Decision": outcome.decision, **outcome.headers}
    if outcome.decision_id:
        headers["X-QS-Decision-Id"] = outcome.decision_id
    return JSONResponse(status_code=outcome.status_code, content=content, headers=headers)


app.state.settings = settings
