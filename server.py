#!/usr/bin/env python3
"""
Official BounceZero MCP Server (Python stdlib JSON-RPC 2.0 over stdio).
Requires Python 3.9+ with zero third party package dependencies.

Environment variables:
  BOUNCEZERO_API_KEY (or BZ_API_KEY): Your bz_live_... API key
  BOUNCEZERO_BASE_URL (optional): Defaults to https://app.bouncezero.io/api/v1
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

SERVER_INFO = {"name": "bouncezero-mcp", "version": "1.0.0"}
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
DEFAULT_BASE_URL = "https://app.bouncezero.io/api/v1"

TOOLS = [
    {
        "name": "verify_email",
        "description": (
            "Verify a single email address with BounceZero 5 stage deterministic SMTP, MX, "
            "catch all, and Secure Email Gateway checks. Returns 65+ fields including "
            "classification, internal_classification, score (0 to 100), provider, and "
            "refunded ($0 charged on unknown verdicts)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "email": {"type": "string", "description": "Email address to verify"}
            },
            "required": ["email"],
        },
    },
    {
        "name": "verify_email_batch",
        "description": "Synchronously verify up to 100 email addresses in a single HTTP request.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "emails": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 100,
                    "description": "Up to 100 email addresses to verify synchronously",
                }
            },
            "required": ["emails"],
        },
    },
    {
        "name": "inspect_domain_mx",
        "description": (
            "Inspect a domain for MX records, provider (Google Workspace, Microsoft 365, "
            "Mimecast, Proofpoint, Yahoo), SPF, DMARC, disposable status, and catch all risk."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Domain name or email address"}
            },
            "required": ["domain"],
        },
    },
    {
        "name": "analyze_email_list",
        "description": "Pre scan an email list for syntax validity, role accounts, disposable domains, and MX distribution.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "emails": {"type": "array", "items": {"type": "string"}}
            },
            "required": ["emails"],
        },
    },
    {
        "name": "submit_or_check_bulk_job",
        "description": "Submit up to 10,000 emails for async bulk verification or check status via job_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "emails": {"type": "array", "items": {"type": "string"}},
                "job_id": {"type": "string"},
            },
        },
    },
]


def _api_key() -> str:
    return (os.environ.get("BOUNCEZERO_API_KEY") or os.environ.get("BZ_API_KEY") or "").strip()


def _base_url() -> str:
    return (os.environ.get("BOUNCEZERO_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")


def _sanitize_untrusted(val, depth: int = 0):
    if depth > 8 or val is None:
        return val
    if isinstance(val, str):
        cleaned = " ".join("".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in val).split())
        return cleaned[:240]
    if isinstance(val, list):
        return [_sanitize_untrusted(item, depth + 1) for item in val]
    if isinstance(val, dict):
        return {k: _sanitize_untrusted(v, depth + 1) for k, v in val.items()}
    return val


def call_bouncezero(method: str, path: str, body=None) -> dict:
    key = _api_key()
    if not key:
        raise RuntimeError(
            "BOUNCEZERO_API_KEY is not set. Create a free API key (100 monthly credits) at https://app.bouncezero.io/integration"
        )
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{_base_url()}{path}",
        data=data,
        method=method,
        headers={
            "X-API-Key": key,
            "Content-Type": "application/json",
            "User-Agent": "bouncezero-mcp-py/1.0.2",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=35) as resp:
            raw = resp.read().decode("utf-8")
            return _sanitize_untrusted(json.loads(raw)) if raw else {}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(err_body)
            detail = parsed.get("detail") or parsed.get("error") or err_body
        except Exception:
            detail = err_body or str(exc)
        raise RuntimeError(f"BounceZero API error ({exc.code}): {detail}") from exc


def handle_tool_call(name: str, args: dict) -> dict:
    a = args or {}
    if name == "verify_email":
        email = str(a.get("email") or "").strip()
        if "@" not in email:
            raise ValueError("Valid email argument is required")
        return call_bouncezero("POST", "/verify", {"email": email})
    if name == "verify_email_batch":
        emails = [str(e).strip() for e in (a.get("emails") or []) if "@" in str(e)]
        if not emails:
            raise ValueError("Non empty emails list is required")
        if len(emails) > 100:
            raise ValueError("verify_email_batch supports up to 100 emails per call")
        return call_bouncezero("POST", "/verify/batch", {"emails": emails})
    if name == "inspect_domain_mx":
        raw_dom = str(a.get("domain") or "").lstrip("@").strip().lower()
        if "@" in raw_dom:
            raw_dom = raw_dom.split("@", 1)[1]
        if "." not in raw_dom:
            raise ValueError("Valid domain argument is required")
        return call_bouncezero("GET", f"/domain/{urllib.parse.quote(raw_dom, safe='')}")
    if name == "analyze_email_list":
        emails = [str(e).strip() for e in (a.get("emails") or []) if str(e).strip()]
        if not emails:
            raise ValueError("Non empty emails list is required")
        return call_bouncezero("POST", "/analyze/list", {"emails": emails})
    if name == "submit_or_check_bulk_job":
        job_id = str(a.get("job_id") or "").strip()
        if job_id:
            return call_bouncezero("GET", f"/verify/bulk/{urllib.parse.quote(job_id, safe='')}/status")
        emails = [str(e).strip() for e in (a.get("emails") or []) if "@" in str(e)]
        if not emails:
            raise ValueError("Provide job_id or a non empty emails list")
        return call_bouncezero("POST", "/verify/bulk", {"emails": emails})
    raise ValueError(f"Unknown tool: {name}")


def _write(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        s = line.strip()
        if not s or s.startswith("Content-Length:"):
            continue
        try:
            msg = json.loads(s)
        except Exception:
            continue
        if not isinstance(msg, dict) or "id" not in msg or msg["id"] is None:
            continue
        req_id = msg["id"]
        method = msg.get("method")
        params = msg.get("params") or {}

        if method == "initialize":
            proto = params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION
            _write({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                },
            })
        elif method == "ping":
            _write({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "tools/list":
            _write({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            t_name = params.get("name", "")
            t_args = params.get("arguments") or {}
            try:
                out = handle_tool_call(t_name, t_args)
                _write({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                        "isError": False,
                    },
                })
            except Exception as exc:
                _write({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
                        "isError": True,
                    },
                })
        else:
            _write({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })


if __name__ == "__main__":
    main()
