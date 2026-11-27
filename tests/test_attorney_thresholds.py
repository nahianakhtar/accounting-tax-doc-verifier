from typing import Any

import pytest

from tax_verifier.engine import audit_invoice_batch, parse_invoice_row


def record(category: str, amount: str, **updates: Any) -> dict[str, Any]:
    return {
        "invoice_id": "LAW-1", "vendor_id": "LAW", "vendor_name": "Fixture Law Corp",
        "invoice_date": "2026-11-01", "category": category, "entity_type": "c_corp", "state": "NY",
        "w9_on_file": True, "tin_masked": "12-3456789", "subtotal_usd": amount, "total_usd": amount,
        **updates,
    }


@pytest.mark.parametrize(
    ("category", "amount", "expected", "form"),
    [
        ("legal", "599.99", False, "BELOW"),
        ("legal", "600.00", False, "BELOW"),
        ("legal", "1999.999999", False, "BELOW"),
        ("legal", "2000.00", True, "1099-NEC"),
        ("attorney_gross_proceeds", "599.999999", False, "BELOW"),
        ("attorney_gross_proceeds", "600.00", True, "1099-MISC"),
        ("attorney_gross_proceeds", "2000.00", True, "1099-MISC"),
    ],
)
@pytest.mark.parametrize("entity_type", ["c_corp", "s_corp"])
def test_irs_attorney_payment_type_boundaries(category: str, amount: str, expected: bool, form: str, entity_type: str) -> None:
    summary = audit_invoice_batch([parse_invoice_row(record(category, amount, entity_type=entity_type))]).vendors[0]
    assert summary.fed_2026_1099_triggered is expected
    assert form in summary.form_type


def test_state_rule_not_inferred_from_residency() -> None:
    report = audit_invoice_batch([parse_invoice_row(record("services", "750.00", entity_type="sole_prop"))])
    assert report.state_rules_configured is False
    assert report.vendors[0].state_or_legal_600_triggered is False
    assert any("State filing" in limitation for limitation in report.limitations)


def test_attorney_category_aggregation_is_not_order_dependent() -> None:
    records = [parse_invoice_row(record("legal", "750.00")),
               parse_invoice_row(record("attorney_gross_proceeds", "650.00", invoice_id="LAW-2"))]
    for ordered in (records, list(reversed(records))):
        with pytest.raises(ValueError, match="mixed category"):
            audit_invoice_batch(ordered)
