"""MCP over streamable HTTP plus a small REST API, for assistants that are not local.

Security defaults:

* Binds to 127.0.0.1. Any other address needs ``--allow-remote`` and TLS.
* Every route except ``/healthz`` needs ``Authorization: Bearer <token>``. Only the
  token's SHA-256 is stored; tokens carry scopes (``read``, optionally ``propose``).
* ``Host`` and ``Origin`` are checked against allow-lists, which stops DNS rebinding:
  a web page in a browser cannot reach the server through a hostile domain.
* Request bodies are capped; tool input is validated strictly by :mod:`.tools`.

MCP responses are plain JSON (the spec lets a server answer a POST without an SSE
stream); the server keeps no session state, so ``GET`` and ``DELETE`` on ``/mcp``
answer 405.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from vfqec.ai import mcp_server, state, tools

MAX_BODY = 512 * 1024
LOOPBACK = {"127.0.0.1", "::1", "localhost"}
# Recognised (never chosen) bind addresses that mean "every interface".
WILDCARD = {"0.0.0.0", "::"}  # nosec B104


def new_token(scopes: tuple[str, ...]) -> str:
    """Create a token, store only its hash and scopes, and return it once."""
    token = "vfqec_" + secrets.token_urlsafe(32)
    doc = {"sha256": hashlib.sha256(token.encode()).hexdigest(), "scopes": list(scopes)}
    state.write_private(state.home() / "http-token.json", json.dumps(doc).encode())
    return token


def _stored_token() -> dict | None:
    doc = state.read_json(state.home() / "http-token.json", None)
    if not doc or not isinstance(doc.get("sha256"), str):
        return None
    return doc


def _host_allowed(host: str, allowed: list[str]) -> bool:
    host = host.strip().lower()
    if host.startswith("["):
        name = host.split("]")[0] + "]"
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return name in {h.lower() for h in allowed}


def _origin_allowed(origin: str, settings: state.Settings) -> bool:
    if origin in settings.allowed_origins:
        return True
    from urllib.parse import urlsplit

    parts = urlsplit(origin)
    return parts.scheme in ("http", "https") and (parts.hostname or "") in {
        "localhost",
        "127.0.0.1",
        "::1",
    }


class _Denied(Exception):
    def __init__(self, response: Response):
        self.response = response


def _authorize(request: Request, settings: state.Settings) -> tuple[str, ...]:
    """Host, Origin and bearer-token checks. Returns the token's scopes."""
    if not _host_allowed(request.headers.get("host", ""), settings.allowed_hosts):
        raise _Denied(JSONResponse({"error": "host not allowed"}, status_code=421))
    origin = request.headers.get("origin")
    if origin and not _origin_allowed(origin, settings):
        raise _Denied(JSONResponse({"error": "origin not allowed"}, status_code=403))
    stored = _stored_token()
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if (
        stored is None
        or scheme.lower() != "bearer"
        or not hmac.compare_digest(
            hashlib.sha256(token.strip().encode()).hexdigest(), stored["sha256"]
        )
    ):
        raise _Denied(
            JSONResponse(
                {"error": "unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer realm="vfqec"'},
            )
        )
    return tuple(s for s in stored.get("scopes", []) if s in state.SCOPES)


async def _body(request: Request) -> bytes:
    length = request.headers.get("content-length")
    if length and (not length.isdigit() or int(length) > MAX_BODY):
        raise _Denied(JSONResponse({"error": "body too large"}, status_code=413))
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY:
            raise _Denied(JSONResponse({"error": "body too large"}, status_code=413))
        chunks.append(chunk)
    return b"".join(chunks)


def create_app(settings: state.Settings | None = None) -> Starlette:
    settings = settings or state.Settings.load()

    def guarded(handler):
        async def endpoint(request: Request) -> Response:
            try:
                scopes = _authorize(request, settings)
                return await handler(request, scopes)
            except _Denied as denied:
                return denied.response

        return endpoint

    async def healthz(request: Request) -> Response:
        if not _host_allowed(request.headers.get("host", ""), settings.allowed_hosts):
            return JSONResponse({"error": "host not allowed"}, status_code=421)
        return JSONResponse({"status": "ok"})

    async def mcp(request: Request, scopes) -> Response:
        if request.method != "POST":
            return Response(status_code=405, headers={"Allow": "POST"})
        version = request.headers.get("mcp-protocol-version")
        if version and version not in mcp_server.SUPPORTED_VERSIONS:
            return JSONResponse({"error": "unsupported MCP protocol version"}, status_code=400)
        raw = await _body(request)
        session = mcp_server.Session(scopes=scopes, source="mcp-http")
        try:
            message = json.loads(raw)
        except ValueError:
            return JSONResponse(
                mcp_server._error(None, mcp_server.PARSE_ERROR, "parse error"), status_code=400
            )
        if isinstance(message, dict) and message.get("method") != "initialize":
            # Stateless: later requests carry the negotiated version in a header.
            session.version = version or "2025-03-26"
        reply = await run_in_threadpool(session.handle, message)
        if reply is None:
            return Response(status_code=202)
        return JSONResponse(reply)

    async def list_tools(request: Request, scopes) -> Response:
        return JSONResponse({"tools": tools.describe(scopes)})

    async def call_tool(request: Request, scopes) -> Response:
        raw = await _body(request)
        try:
            args = json.loads(raw) if raw.strip() else {}
        except ValueError:
            return JSONResponse({"ok": False, "error": "invalid JSON body"}, status_code=400)
        result = await run_in_threadpool(
            tools.call, request.path_params["name"], args, scopes=scopes, source="rest"
        )
        status = 200
        if not result["ok"]:
            error = result["error"]
            status = 404 if "unknown tool" in error else 403 if "scope" in error else 400
        return JSONResponse(result, status_code=status)

    return Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/mcp", guarded(mcp), methods=["GET", "POST", "DELETE"]),
            Route("/v1/tools", guarded(list_tools), methods=["GET"]),
            Route("/v1/tools/{name}", guarded(call_tool), methods=["POST"]),
        ]
    )


def serve(
    host: str,
    port: int,
    *,
    allow_remote: bool = False,
    certfile: str | None = None,
    keyfile: str | None = None,
) -> None:  # pragma: no cover - starts a server
    import uvicorn

    if host not in LOOPBACK:
        if not allow_remote:
            raise SystemExit("refusing to listen beyond this machine without --allow-remote")
        if not (certfile and keyfile):
            raise SystemExit("--allow-remote needs --tls-cert and --tls-key")
    if _stored_token() is None:
        raise SystemExit("no token yet; run 'vfqec ai token' first")
    settings = state.Settings.load()
    if host in WILDCARD:
        # A wildcard is a bind address, never a Host header: require a real name.
        if not any(h.lower() not in LOOPBACK | {"[::1]"} for h in settings.allowed_hosts):
            raise SystemExit("add this machine's DNS name with 'vfqec ai init --allowed-host'")
    elif host not in LOOPBACK and host not in settings.allowed_hosts:
        raise SystemExit(f"add {host} (or its DNS name) to allowed_hosts in settings.json first")
    uvicorn.run(
        create_app(settings),
        host=host,
        port=port,
        ssl_certfile=certfile,
        ssl_keyfile=keyfile,
        server_header=False,
        log_level="warning",
    )
