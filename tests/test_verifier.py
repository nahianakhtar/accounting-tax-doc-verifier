from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from tax_verifier.engine import (
    audit_invoice_batch,
    build_merkle_tree,
    export_iris_1099_csv,
    parse_invoice_row,
    verify_merkle_proof,
)
from tax_verifier.server import make_handler


def _sample_invoices() -> list[dict[str, Any]]:
    return [
        {
            "invoice_id": "INV-1001",
            "vendor_id": "V-APEX",
            "vendor_name": "Apex Cloud Consulting",
            "invoice_date": "2026-10-04",
            "category": "services",
            "entity_type": "sole_prop",
            "state": "NY",
            "w9_on_file": True,
            "tin_masked": "12-3456789",
            "subtotal_usd": "1250.00",
            "tax_usd": "0.00",
            "total_usd": "1250.00",
        },
        {
            "invoice_id": "INV-1002",
            "vendor_id": "V-APEX",
            "vendor_name": "Apex Cloud Consulting",
            "invoice_date": "2026-11-12",
            "category": "services",
            "entity_type": "sole_prop",
            "state": "NY",
            "w9_on_file": True,
            "tin_masked": "12-3456789",
            "subtotal_usd": "900.00",
            "tax_usd": "0.00",
            "total_usd": "900.00",
        },
        {
            "invoice_id": "INV-2001",
            "vendor_id": "V-STATE600",
            "vendor_name": "Hudson Design Studio",
            "invoice_date": "2026-11-15",
            "category": "services",
            "entity_type": "llc_partnership",
            "state": "NY",
            "w9_on_file": False,
            "tin_masked": "",
            "subtotal_usd": "1200.00",
            "tax_usd": "0.00",
            "total_usd": "1200.00",
        },
        {
            "invoice_id": "INV-3001",
            "vendor_id": "V-LAW",
            "vendor_name": "Mercer Legal LLP",
            "invoice_date": "2026-11-18",
            "category": "legal",
            "entity_type": "c_corp",
            "state": "TX",
            "w9_on_file": True,
            "tin_masked": "98-7654321",
            "subtotal_usd": "750.00",
            "tax_usd": "0.00",
            "total_usd": "750.00",
        },
    ]


def test_2026_obbba_dual_thresholds_backup_wh_and_merkle() -> None:
    recs = [parse_invoice_row(r) for r in _sample_invoices()]
    report = audit_invoice_batch(recs, state_600_states=frozenset({"NY"}))
    by_vid = {v.vendor_id: v for v in report.vendors}

    # V-APEX: $2,150 >= $2,000 Federal 2026 OBBBA 1099-NEC threshold; valid W-9 -> $0 backup WH
    assert by_vid["V-APEX"].fed_2026_1099_triggered is True
    assert by_vid["V-APEX"].backup_withholding_micro == 0

    # Caller-supplied NY $600 scenario; missing W-9 exposure estimate is $288.00.
    assert by_vid["V-STATE600"].fed_2026_1099_triggered is False
    assert by_vid["V-STATE600"].state_or_legal_600_triggered is True
    assert by_vid["V-STATE600"].backup_withholding_usd == "$288.00"

    # $750 attorney service fees fall below the 2026 $2,000 federal threshold.
    assert by_vid["V-LAW"].fed_2026_1099_triggered is False
    assert "BELOW" in by_vid["V-LAW"].form_type

    # Merkle inclusion proof succeeds, then rejects 1-cent tamper
    leaves = [r.canonical_leaf_json() for r in recs]
    root, proofs = build_merkle_tree(leaves)
    assert root == report.merkle_root
    assert verify_merkle_proof(leaves[1], proofs[1], root) is True
    assert verify_merkle_proof(leaves[1].replace("900000000", "900000001"), proofs[1], root) is False

    csv_out = export_iris_1099_csv(report)
    assert "V-APEX" in csv_out and "V-STATE600" in csv_out and "V-LAW" not in csv_out


def test_duplicate_math_drift_and_split_structuring() -> None:
    raw = [
        {
            "invoice_id": "INV-900",
            "vendor_id": "V-SPLIT",
            "vendor_name": "Split Vendor LLC",
            "invoice_date": "2026-11-01",
            "category": "services",
            "entity_type": "sole_prop",
            "state": "NY",
            "w9_on_file": True,
            "tin_masked": "45-1234567",
            "subtotal_usd": "620.00",
            "tax_usd": "0.00",
            "total_usd": "620.00",
        },
        {
            "invoice_id": "INV-900",
            "vendor_id": "V-SPLIT",
            "vendor_name": "Split Vendor LLC",
            "invoice_date": "2026-11-01",
            "category": "services",
            "entity_type": "sole_prop",
            "state": "NY",
            "w9_on_file": True,
            "tin_masked": "45-1234567",
            "subtotal_usd": "620.00",
            "tax_usd": "0.00",
            "total_usd": "620.00",
        },
        {
            "invoice_id": "INV-901",
            "vendor_id": "V-SPLIT",
            "vendor_name": "Split Vendor LLC",
            "invoice_date": "2026-11-04",
            "category": "services",
            "entity_type": "sole_prop",
            "state": "NY",
            "w9_on_file": True,
            "tin_masked": "45-1234567",
            "subtotal_usd": "550.00",
            "tax_usd": "10.00",
            "total_usd": "565.00",
        },
    ]
    report = audit_invoice_batch([parse_invoice_row(r) for r in raw], split_cap_micro=1_000_000_000)
    assert len(report.exact_duplicates) == 1
    assert len(report.math_mismatches) == 1
    assert len(report.split_structuring_alerts) >= 1
    assert report.passed_clean is False


def test_mcp_streamable_http_webhook_dedup_and_vercel_handler() -> None:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(stripe_secret="whsec_test"))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        rpc_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            method="POST",
            headers={"Content-Type": "application/json"},
            data=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "audit_invoice_ledger_2026", "arguments": {"invoices": _sample_invoices()}},
                }
            ).encode("utf-8"),
        )
        with urllib.request.urlopen(rpc_req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            sc = payload["result"]["structuredContent"]
            assert sc["report"]["invoice_count"] == 4

        evt = json.dumps({"id": "evt_1"}).encode("utf-8")
        sig = hmac.new(b"whsec_test", evt, hashlib.sha256).hexdigest()
        wh_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhooks/stripe",
            method="POST",
            headers={"Content-Type": "application/json", "Stripe-Signature": sig},
            data=evt,
        )
        with urllib.request.urlopen(wh_req, timeout=5) as r1:
            assert json.loads(r1.read().decode("utf-8"))["applied"] is True
        with urllib.request.urlopen(wh_req, timeout=5) as r2:
            assert json.loads(r2.read().decode("utf-8"))["already_processed"] is True
    finally:
        srv.shutdown()
        srv.server_close()

    entry = Path(__file__).resolve().parent.parent / "api" / "index.py"
    spec = importlib.util.spec_from_file_location("tax_vercel_entry", entry)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert issubclass(mod.handler, BaseHTTPRequestHandler)
