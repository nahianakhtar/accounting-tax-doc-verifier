"""Zero-dependency HTTP + MCP 2025-11-25 Server & CLI for Accounting/1099 Verification."""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import json
import os
import sys
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from tax_verifier.engine import (
    audit_invoice_batch,
    build_merkle_tree,
    export_iris_1099_csv,
    parse_invoice_row,
    verify_merkle_proof,
)

MCP_PROTOCOL_VERSION = "2025-11-25"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "audit_invoice_ledger_2026",
        "description": "Review invoice math and 2026 federal scenarios: $2,000 service/attorney fees, $600 attorney gross proceeds. Includes withholding exposure estimates, anomaly flags and Merkle proofs. State rules need separate review.",
        "inputSchema": {
            "type": "object",
            "required": ["invoices"],
            "properties": {
                "invoices": {"type": "array", "items": {"type": "object"}},
                "split_cap_usd": {"type": ["string", "number"], "default": "1000.00"},
            },
        },
    },
    {
        "name": "verify_invoice_merkle_proof",
        "description": "Verify a single canonical invoice leaf against a batch SHA-256 Merkle root.",
        "inputSchema": {
            "type": "object",
            "required": ["invoice", "proof", "expected_root"],
            "properties": {
                "invoice": {"type": "object"},
                "proof": {"type": "array"},
                "expected_root": {"type": "string"},
            },
        },
    },
]


def verify_hmac(payload: bytes, sig: str, secret: str) -> bool:
    cleaned = sig.strip().removeprefix("sha256=")
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, cleaned)


def execute_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "audit_invoice_ledger_2026":
        raw_rows = args.get("invoices") or []
        records = [parse_invoice_row(r) for r in raw_rows]
        cap_str = str(args.get("split_cap_usd", "1000.00")).replace("$", "").replace(",", "")
        cap_micro = int(float(cap_str) * 1_000_000)
        report = audit_invoice_batch(records, split_cap_micro=cap_micro)
        _, proofs = build_merkle_tree([r.canonical_leaf_json() for r in records])
        return {
            "report": asdict(report),
            "iris_1099_csv": export_iris_1099_csv(report),
            "first_leaf_proof": proofs[0] if proofs else [],
        }
    if name == "verify_invoice_merkle_proof":
        rec = parse_invoice_row(args["invoice"])
        proof_raw = args.get("proof") or []
        expected_root = str(args["expected_root"])
        valid = verify_merkle_proof(rec.canonical_leaf_json(), proof_raw, expected_root)
        return {"valid": valid, "leaf_invoice_id": rec.invoice_id, "expected_root": expected_root}
    raise KeyError(f"Unknown tool: {name}")


def make_handler(stripe_secret: str = "", polar_secret: str = "") -> type[BaseHTTPRequestHandler]:
    processed_events: set[str] = set()

    class VerifierHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in ("/", "/health"):
                self._send(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "accounting-tax-doc-verifier",
                        "mcp_protocol": MCP_PROTOCOL_VERSION,
                        "tax_year_rules": "2026 federal scenarios: $2,000 services/attorney fees; $600 attorney gross proceeds. CSV is a review workpaper.",
                        "endpoints": ["/health", "/v1/audit", "/mcp", "/webhooks/stripe", "/webhooks/polar"],
                    },
                )
                return
            self._send(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 2 * 1024 * 1024))
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON payload"})
                return

            if path == "/v1/audit":
                try:
                    out = execute_tool("audit_invoice_ledger_2026", body)
                    self._send(HTTPStatus.OK, out)
                except (KeyError, ValueError) as exc:
                    self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/mcp":
                req_id = body.get("id", 1)
                method = str(body.get("method", ""))
                if method == "initialize":
                    self._send(
                        HTTPStatus.OK,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "protocolVersion": MCP_PROTOCOL_VERSION,
                                "serverInfo": {"name": "accounting-tax-doc-verifier", "version": "1.0.0"},
                                "capabilities": {"tools": {}},
                            },
                        },
                    )
                    return
                if method == "tools/list":
                    self._send(HTTPStatus.OK, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}})
                    return
                if method == "tools/call":
                    params = body.get("params") or {}
                    tname = str(params.get("name", ""))
                    targs = params.get("arguments") or {}
                    try:
                        structured = execute_tool(tname, targs)
                        self._send(
                            HTTPStatus.OK,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "content": [{"type": "text", "text": json.dumps(structured)}],
                                    "structuredContent": structured,
                                    "isError": False,
                                },
                            },
                        )
                    except (KeyError, ValueError) as exc:
                        self._send(
                            HTTPStatus.BAD_REQUEST,
                            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}},
                        )
                    return
                self._send(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}},
                )
                return

            if path in ("/webhooks/stripe", "/webhooks/polar"):
                provider = "stripe" if path.endswith("stripe") else "polar"
                secret = stripe_secret if provider == "stripe" else polar_secret
                sig = self.headers.get("Stripe-Signature" if provider == "stripe" else "X-Polar-Signature", "")
                if not secret or not verify_hmac(raw, sig, secret):
                    self._send(HTTPStatus.UNAUTHORIZED, {"error": f"Invalid {provider} signature"})
                    return
                evt_id = str(body.get("id", ""))
                if evt_id in processed_events:
                    self._send(HTTPStatus.OK, {"applied": False, "already_processed": True, "event_id": evt_id})
                    return
                processed_events.add(evt_id)
                self._send(HTTPStatus.OK, {"applied": True, "already_processed": False, "event_id": evt_id})
                return

            self._send(HTTPStatus.NOT_FOUND, {"error": f"Unknown POST route: {path}"})

    return VerifierHandler


def audit_csv_file(csv_path: Path) -> dict[str, Any]:
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        rows = [parse_invoice_row(dict(r)) for r in reader]
    report = audit_invoice_batch(rows)
    return {"report": asdict(report), "iris_1099_csv": export_iris_1099_csv(report)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="2026 Accounting & IRS 1099-NEC/MISC Verification Engine")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8094)
    parser.add_argument("--audit-csv", type=Path, help="Run offline deterministic audit on an invoice CSV file")
    args = parser.parse_args(argv)

    if args.audit_csv:
        out = audit_csv_file(args.audit_csv)
        print(json.dumps(out, indent=2))
        return 0 if out["report"]["passed_clean"] else 2

    srv = ThreadingHTTPServer(
        (args.host, args.port),
        make_handler(
            stripe_secret=os.environ.get("STRIPE_WEBHOOK_SECRET", ""),
            polar_secret=os.environ.get("POLAR_WEBHOOK_SECRET", ""),
        ),
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
