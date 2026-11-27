"""Zero-dependency 2026 Accounting, 1099-NEC/MISC, Benford & Merkle Verification Engine."""

from tax_verifier.engine import (
    AuditBatchReport,
    InvoiceRecord,
    VendorComplianceSummary,
    audit_invoice_batch,
    build_merkle_tree,
    export_iris_1099_csv,
    usd_to_micro,
    verify_merkle_proof,
)

__all__ = [
    "AuditBatchReport",
    "InvoiceRecord",
    "VendorComplianceSummary",
    "audit_invoice_batch",
    "build_merkle_tree",
    "export_iris_1099_csv",
    "usd_to_micro",
    "verify_merkle_proof",
]
__version__ = "1.0.0"
