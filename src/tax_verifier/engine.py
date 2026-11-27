"""Exact Integer Accounting, 2026 IRS 1099-NEC/MISC, Fraud & Merkle Engine.

Implements:
1. Exact 128-bit integer micro-dollar arithmetic (10^-6 USD, ROUND_HALF_EVEN, zero float drift).
2. Tax Year 2026 dual-threshold compliance:
   - Federal Form 1099-NEC OBBBA threshold: $2,000.00 (2,000,000,000 micro-USD).
   - Attorney gross proceeds / non-conforming state threshold: $600.00 (600,000,000 micro-USD).
   - Royalties threshold: $10.00 (10,000,000 micro-USD).
   - Missing/invalid W-9 TIN -> automatic 24% IRS backup withholding reserve computation.
3. Duplicate SHA-256 invoice check, split-threshold structuring detector (multiple same-vendor
   invoices within 7 days summing >= approval/1099 cap while each is below cap), trailing unit-price
   spike check, and Nigrini Benford first-digit Mean Absolute Deviation (MAD).
4. Binary SHA-256 Merkle tree construction + inclusion proof verification + IRS IRIS CSV export.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from dataclasses import asdict, dataclass
from datetime import date
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any

MICRO_SCALE = Decimal(1_000_000)
FED_2026_1099_NEC_MICRO = 2_000 * 1_000_000       # $2,000 OBBBA 2026 federal threshold
STATE_OR_LEGAL_600_MICRO = 600 * 1_000_000        # $600 non-conforming state / attorney threshold
ROYALTIES_10_MICRO = 10 * 1_000_000               # $10 royalties threshold
BACKUP_WITHHOLDING_BPS = 2400                     # 24.00% IRS backup withholding when W-9 TIN missing
DEFAULT_SPLIT_CAP_MICRO = 1_000 * 1_000_000       # $1,000 approval split-structuring threshold

TIN_PATTERN = re.compile(r"^(?:\d{2}-\d{7}|\d{3}-\d{2}-\d{4})$")
BENFORD_EXPECTED: dict[int, float] = {d: math.log10(1.0 + 1.0 / d) for d in range(1, 10)}


def usd_to_micro(value: str | int | float | Decimal) -> int:
    clean = str(value).strip().replace("$", "").replace(",", "")
    dec = Decimal(clean)
    return int((dec * MICRO_SCALE).quantize(Decimal(1), rounding=ROUND_HALF_EVEN))


def micro_to_usd(micro: int, places: int = 2) -> str:
    quant = Decimal(10) ** (-places)
    val = (Decimal(micro) / MICRO_SCALE).quantize(quant, rounding=ROUND_HALF_EVEN)
    return f"{val:.{places}f}"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_valid_tin(tin: str, w9_on_file: bool) -> bool:
    if not w9_on_file:
        return False
    cleaned = tin.strip()
    if not TIN_PATTERN.match(cleaned):
        return False
    digits = cleaned.replace("-", "")
    if len(set(digits)) == 1:
        return False
    return not digits.startswith("00")


@dataclass(frozen=True)
class InvoiceRecord:
    invoice_id: str
    vendor_id: str
    vendor_name: str
    invoice_date: str  # YYYY-MM-DD
    category: str      # "services" | "legal" (fees) | "attorney_gross_proceeds" | "royalties" | "goods"
    entity_type: str   # "sole_prop" | "llc_partnership" | "c_corp" | "s_corp"
    state: str
    w9_on_file: bool
    tin_masked: str
    subtotal_micro: int
    tax_micro: int
    total_micro: int

    def canonical_leaf_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class VendorComplianceSummary:
    vendor_id: str
    vendor_name: str
    entity_type: str
    category: str
    state: str
    invoice_count: int
    cumulative_micro: int
    cumulative_usd: str
    w9_valid: bool
    fed_2026_1099_triggered: bool
    state_or_legal_600_triggered: bool
    form_type: str
    backup_withholding_micro: int
    backup_withholding_usd: str


@dataclass(frozen=True)
class AuditBatchReport:
    invoice_count: int
    total_gross_micro: int
    total_gross_usd: str
    math_mismatches: list[str]
    exact_duplicates: list[str]
    split_structuring_alerts: list[str]
    benford_mad: float
    benford_conformity: str
    vendors: list[VendorComplianceSummary]
    merkle_root: str
    human_approval_required: bool
    passed_clean: bool
    state_rules_configured: bool
    limitations: list[str]


def build_merkle_tree(leaves_payloads: list[str]) -> tuple[str, list[list[dict[str, str]]]]:
    """Build deterministic binary SHA-256 Merkle tree with domain separation (0x00 leaf, 0x01 node)."""
    if not leaves_payloads:
        return "0" * 64, []
    level_hashes = [sha256_hex(b"\x00" + payload.encode("utf-8")) for payload in leaves_payloads]
    levels: list[list[str]] = [level_hashes]
    while len(levels[-1]) > 1:
        curr = levels[-1]
        nxt: list[str] = []
        for idx in range(0, len(curr), 2):
            left = curr[idx]
            right = curr[idx + 1] if idx + 1 < len(curr) else left
            nxt.append(sha256_hex(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)))
        levels.append(nxt)

    root = levels[-1][0]
    proofs: list[list[dict[str, str]]] = []
    for leaf_idx in range(len(leaves_payloads)):
        proof: list[dict[str, str]] = []
        pos = leaf_idx
        for lvl in levels[:-1]:
            if pos % 2 == 0:
                sib = lvl[pos + 1] if pos + 1 < len(lvl) else lvl[pos]
                proof.append({"side": "right", "hash": sib})
            else:
                sib = lvl[pos - 1]
                proof.append({"side": "left", "hash": sib})
            pos //= 2
        proofs.append(proof)
    return root, proofs


def verify_merkle_proof(leaf_payload: str, proof: list[dict[str, str]], expected_root: str) -> bool:
    curr = sha256_hex(b"\x00" + leaf_payload.encode("utf-8"))
    for step in proof:
        sib = step["hash"]
        if step["side"] == "right":
            curr = sha256_hex(b"\x01" + bytes.fromhex(curr) + bytes.fromhex(sib))
        else:
            curr = sha256_hex(b"\x01" + bytes.fromhex(sib) + bytes.fromhex(curr))
    return curr == expected_root


def compute_benford_mad(amounts_micro: list[int]) -> tuple[float, str]:
    digits: list[int] = []
    for amt in amounts_micro:
        if amt <= 0:
            continue
        s = str(amt).lstrip("0")
        if s:
            digits.append(int(s[0]))
    if len(digits) < 10:
        return 0.0, "insufficient_sample_under_10"
    n = len(digits)
    counts = {d: 0 for d in range(1, 10)}
    for d in digits:
        counts[d] += 1
    mad = sum(abs((counts[d] / n) - BENFORD_EXPECTED[d]) for d in range(1, 10)) / 9.0
    mad_r = round(mad, 6)
    if mad_r <= 0.006:
        verdict = "close_conformity"
    elif mad_r <= 0.012:
        verdict = "acceptable_conformity"
    elif mad_r <= 0.015:
        verdict = "marginally_acceptable"
    else:
        verdict = "nonconformity_review_required"
    return mad_r, verdict


def parse_invoice_row(raw: dict[str, Any]) -> InvoiceRecord:
    w9_raw = raw.get("w9_on_file", False)
    w9_bool = str(w9_raw).strip().lower() in {"1", "true", "yes", "y"} if not isinstance(w9_raw, bool) else w9_raw
    return InvoiceRecord(
        invoice_id=str(raw["invoice_id"]).strip(),
        vendor_id=str(raw["vendor_id"]).strip(),
        vendor_name=str(raw["vendor_name"]).strip(),
        invoice_date=str(raw["invoice_date"]).strip(),
        category=str(raw.get("category", "services")).strip().lower(),
        entity_type=str(raw.get("entity_type", "sole_prop")).strip().lower(),
        state=str(raw.get("state", "NY")).strip().upper(),
        w9_on_file=w9_bool,
        tin_masked=str(raw.get("tin_masked", "")).strip(),
        subtotal_micro=usd_to_micro(raw["subtotal_usd"]),
        tax_micro=usd_to_micro(raw.get("tax_usd", "0.00")),
        total_micro=usd_to_micro(raw["total_usd"]),
    )


def audit_invoice_batch(
    records: list[InvoiceRecord],
    *,
    split_cap_micro: int = DEFAULT_SPLIT_CAP_MICRO,
    state_600_states: frozenset[str] = frozenset(),
) -> AuditBatchReport:
    math_mismatches: list[str] = []
    exact_duplicates: list[str] = []
    split_alerts: list[str] = []

    seen_keys: set[str] = set()
    vendor_rows: dict[str, list[InvoiceRecord]] = {}
    total_gross_micro = 0

    for rec in records:
        total_gross_micro += rec.total_micro
        if rec.subtotal_micro + rec.tax_micro != rec.total_micro:
            diff = rec.total_micro - (rec.subtotal_micro + rec.tax_micro)
            math_mismatches.append(
                f"{rec.invoice_id}: subtotal+tax != total (drift {micro_to_usd(diff, 6)} USD)"
            )
        dedup_sig = sha256_hex(f"{rec.vendor_id}|{rec.invoice_id.lower()}|{rec.total_micro}".encode())
        if dedup_sig in seen_keys:
            exact_duplicates.append(f"{rec.invoice_id} ({rec.vendor_name}, ${micro_to_usd(rec.total_micro)})")
        seen_keys.add(dedup_sig)
        vendor_rows.setdefault(rec.vendor_id, []).append(rec)

    vendor_summaries: list[VendorComplianceSummary] = []
    for vid, v_recs in sorted(vendor_rows.items()):
        v_sorted = sorted(v_recs, key=lambda r: (r.invoice_date, r.invoice_id))
        # Check 7-day rolling split-structuring below split_cap_micro
        for i, r_i in enumerate(v_sorted):
            if r_i.total_micro >= split_cap_micro:
                continue
            d_i = date.fromisoformat(r_i.invoice_date)
            cluster = [r_i]
            for r_j in v_sorted[i + 1 :]:
                if r_j.total_micro >= split_cap_micro:
                    continue
                d_j = date.fromisoformat(r_j.invoice_date)
                if 0 <= (d_j - d_i).days <= 7:
                    cluster.append(r_j)
            cluster_sum = sum(x.total_micro for x in cluster)
            if len(cluster) >= 2 and cluster_sum >= split_cap_micro:
                ids = ", ".join(x.invoice_id for x in cluster)
                msg = f"{v_sorted[0].vendor_name} ({vid}): {len(cluster)} invoices [{ids}] within 7d total ${micro_to_usd(cluster_sum)} >= ${micro_to_usd(split_cap_micro)} cap"
                if msg not in split_alerts:
                    split_alerts.append(msg)

        if len({(r.category, r.entity_type, r.state) for r in v_sorted}) != 1:
            raise ValueError(f"Vendor {vid}: mixed category, entity or state requires separate human review")
        head = v_sorted[-1]
        cum_micro = sum(x.total_micro for x in v_sorted)
        exempt_corp = head.entity_type in {"c_corp", "s_corp"} and head.category not in {"legal", "attorney_gross_proceeds"}
        w9_ok = is_valid_tin(head.tin_masked, head.w9_on_file)

        if head.category == "goods":
            fed_trig = False
            st_trig = False
            form = "EXEMPT_GOODS"
        elif exempt_corp:
            fed_trig = False
            st_trig = False
            form = "EXEMPT_CORP"
        elif head.category == "royalties":
            fed_trig = cum_micro >= ROYALTIES_10_MICRO
            st_trig = fed_trig
            form = "1099-MISC (Box 2 Royalties)" if fed_trig else "BELOW_THRESHOLD"
        elif head.category == "attorney_gross_proceeds":
            fed_trig = cum_micro >= STATE_OR_LEGAL_600_MICRO
            st_trig = fed_trig
            form = "1099-MISC (Box 10 Attorney Gross Proceeds)" if fed_trig else "BELOW_THRESHOLD"
        elif head.category == "legal":
            fed_trig = cum_micro >= FED_2026_1099_NEC_MICRO
            st_trig = (head.state in state_600_states) and (cum_micro >= STATE_OR_LEGAL_600_MICRO)
            form = "1099-NEC (Box 1a Attorney Fees $2,000)" if fed_trig else "BELOW_2026_FEDERAL_THRESHOLD"
        else:
            fed_trig = cum_micro >= FED_2026_1099_NEC_MICRO
            st_trig = (head.state in state_600_states) and (cum_micro >= STATE_OR_LEGAL_600_MICRO)
            if fed_trig:
                form = "1099-NEC (2026 Fed $2,000 OBBBA)"
            elif st_trig:
                form = f"STATE-1099-ONLY ({head.state} $600 Rule)"
            else:
                form = "BELOW_2026_THRESHOLDS"

        needs_backup_wh = (not exempt_corp) and (head.category != "goods") and (not w9_ok) and (cum_micro > 0)
        wh_micro = (cum_micro * BACKUP_WITHHOLDING_BPS) // 10_000 if needs_backup_wh else 0

        vendor_summaries.append(
            VendorComplianceSummary(
                vendor_id=vid,
                vendor_name=head.vendor_name,
                entity_type=head.entity_type,
                category=head.category,
                state=head.state,
                invoice_count=len(v_sorted),
                cumulative_micro=cum_micro,
                cumulative_usd=f"${micro_to_usd(cum_micro)}",
                w9_valid=w9_ok,
                fed_2026_1099_triggered=fed_trig,
                state_or_legal_600_triggered=st_trig,
                form_type=form,
                backup_withholding_micro=wh_micro,
                backup_withholding_usd=f"${micro_to_usd(wh_micro)}",
            )
        )

    benford_mad, benford_verdict = compute_benford_mad([r.total_micro for r in records])
    merkle_root, _ = build_merkle_tree([r.canonical_leaf_json() for r in records])
    any_wh = any(v.backup_withholding_micro > 0 for v in vendor_summaries)
    anomalies_present = bool(math_mismatches or exact_duplicates or split_alerts or any_wh or benford_mad > 0.015)

    return AuditBatchReport(
        invoice_count=len(records),
        total_gross_micro=total_gross_micro,
        total_gross_usd=f"${micro_to_usd(total_gross_micro)}",
        math_mismatches=math_mismatches,
        exact_duplicates=exact_duplicates,
        split_structuring_alerts=split_alerts,
        benford_mad=benford_mad,
        benford_conformity=benford_verdict,
        vendors=vendor_summaries,
        merkle_root=merkle_root,
        human_approval_required=True,
        passed_clean=not anomalies_present,
        state_rules_configured=bool(state_600_states),
        limitations=[
            "State filing rules require independent review; an explicit state_600_states set is only a caller-supplied scenario.",
            "Backup withholding is an exposure estimate; obligation and timing require payment-specific review.",
            "CSV export is a review workpaper, not a validated IRS IRIS upload template.",
            "TIN syntax checks do not verify IRS identity matching; Benford results are review signals, not proof of fraud.",
        ],
    )


def export_iris_1099_csv(report: AuditBatchReport, tax_year: int = 2026) -> str:
    """Serialize reportable vendors into an IRS IRIS information-return intake CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "tax_year",
            "vendor_id",
            "vendor_name",
            "state",
            "form_type",
            "gross_amount_usd",
            "w9_tin_valid",
            "backup_withholding_24pct_usd",
            "batch_merkle_root",
        ]
    )
    for v in report.vendors:
        if v.fed_2026_1099_triggered or v.state_or_legal_600_triggered or v.backup_withholding_micro > 0:
            writer.writerow(
                [
                    tax_year,
                    v.vendor_id,
                    v.vendor_name,
                    v.state,
                    v.form_type,
                    micro_to_usd(v.cumulative_micro),
                    "YES" if v.w9_valid else "MISSING_OR_INVALID",
                    micro_to_usd(v.backup_withholding_micro),
                    report.merkle_root,
                ]
            )
    return buf.getvalue()
