# Accounting workpaper verifier

**Author:** **NAHIAN AKHTAR** · Senior AI Systems & QA Automation Engineer (New York, NY) · [nahianakhtar.github.io](https://nahianakhtar.github.io/)

Python 3.12 invoice reconciliation, 2026 federal reporting scenarios, anomaly review and SHA-256 Merkle proofs. Runtime dependencies: zero. License: MIT.

The local engine distinguishes these federal payment categories:

| Category | 2026 threshold | Form |
| --- | --- | --- |
| services | $2,000 | 1099-NEC |
| legal (attorney service fees) | $2,000 | 1099-NEC, box 1a |
| `attorney_gross_proceeds` | $600 | 1099-MISC, box 10 |
| royalties | $10 | 1099-MISC, box 2 |

Attorney service fees and attorney gross proceeds retain the exception to the corporate exemption. The two payment types must be identified separately. Vendors with mixed payment categories, entity types or states are refused for human review rather than classified using the final invoice.

Source checked November 27, 2026: [IRS instructions for Forms 1099-MISC and 1099-NEC](https://www.irs.gov/instructions/i1099mec), Payments to attorneys.

State reporting is not evaluated by default. The Python `state_600_states` option models an explicitly supplied $600 state scenario; it does not establish any state's current filing law. Confirm state, payment type, tax year and filing conditions independently.

Money uses Python integers scaled to millionths of a dollar with decimal input rounding. The model is arbitrary precision, not a fixed 128-bit ledger. Missing-W-9 withholding output is an exposure estimate, not a determination of withholding timing or legal liability. TIN formatting checks do not establish IRS identity matching. Benford and split-invoice flags are signals for review, not findings of fraud. CSV output is a workpaper, not a certified IRIS upload file. Human approval is always required.

The repository also provides HTTP/MCP endpoints, webhook fixtures, a Vercel entrypoint, Dockerfile and GitHub Action. Local tests do not certify deployment or payment processing.

## Verify locally

```bash
ruff check .
mypy --strict src
PYTHONPATH=src pytest -q
PYTHONPATH=src python3 -m tax_verifier.server --host 127.0.0.1 --port 8094
```

The public demo and previously distributed release need the same correction before further promotion. This local repair has not been pushed or deployed.
