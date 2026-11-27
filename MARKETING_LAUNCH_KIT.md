# PR, Branding, Marketing & Sales Launch Kit (`accounting-tax-doc-verifier`)

## 1. Show HN Post (Hacker News)

**Title**: `Show HN: Zero-dep Python 2026 IRS 1099-NEC ($2,000 OBBBA / $600 State) & Merkle Ledger Verifier`

**Body**:
Tax Year 2026 raises the federal Form 1099-NEC threshold from `$600` to `$2,000` while retiring the legacy IRS FIRE portal in favor of IRIS. Most AP scripts and spreadsheets still hardcode `$600`, ignore non-conforming `$600` states (NY, CA, MA, NJ, PA, VT) or `$600` attorney fee exceptions, and leak cents through IEEE-754 floats.

I built `accounting-tax-doc-verifier` in pure Python 3.12 stdlib (`0` external runtime packages):

1. Exact integer micro-dollar (`10^-6 USD`) math with `ROUND_HALF_EVEN` rounding and zero cent drift.
2. Dual-threshold 2026 classifier (`$2,000` federal OBBBA vs `$600` state/attorney and `$10` royalties) plus `24%` IRS backup withholding alerts when a valid Form W-9 TIN is missing.
3. Duplicate SHA-256 check, 7-day rolling split-invoice detector, and Nigrini Benford first-digit MAD scoring.
4. Binary SHA-256 Merkle tree inclusion proofs, IRS IRIS CSV export, MCP `2025-11-25` HTTP endpoint, and Vercel/Stripe serverless support.

Interactive browser workpaper (zero API keys): https://nahianakhtar.github.io/demos/tax-doc-verifier/
MIT Source & `v1.0.0` Release: https://github.com/nahianakhtar/accounting-tax-doc-verifier

## 2. LinkedIn Engineering Post #3 (Staged in Clone Sandbox)

Tax Year 2026 introduces a tricky split for accounting and finance engineering teams: federal Form 1099-NEC moves to `$2,000` while non-conforming states and legal fee rules still trigger at `$600`, and legacy IRS FIRE e-filing gives way to IRIS CSV intake.

I shipped an open-source, zero-dependency Python 3.12 verification engine (`accounting-tax-doc-verifier`) paired with a browser workpaper simulator:

1. Exact 128-bit micro-dollar ledger checks (`subtotal + tax == total` with zero float drift).
2. Dual 2026 federal `$2,000` vs `$600` state/legal classification plus automatic `24%` missing W-9 backup withholding calculation.
3. Rolling 7-day split-invoice structuring detection, duplicate SHA-256 guards, and SHA-256 Merkle inclusion proofs before human sign-off.

Try the live workpaper bench: https://nahianakhtar.github.io/demos/tax-doc-verifier/
MIT repo & `v1.0.0` release: https://github.com/nahianakhtar/accounting-tax-doc-verifier

#AccountingTech #Python #FinTech #TaxAutomation #MCP

## 3. Direct CPA & Controller Risk-Reversed Pilot Pitch (`$1,000` Pilot + `$350/mo`)

Hello [Managing Partner / Controller],
Ahead of January 2027 IRIS 1099 filing, teams reconciling QuickBooks or Xero CSV exports face dual `$2,000` federal vs `$600` state/legal rules, missing vendor W-9s (`24%` backup withholding risk), and duplicate or split vendor bills.

I can deploy an offline-first verification pipeline tailored to your chart of accounts (`$1,000` fixed two-week pilot under a written New York SOW, plus optional `$350/mo` seasonal support; completion milestone clears only after `100%` math and duplicate accuracy on 20 sample invoices).

Test the 2026 dual-threshold rules and Merkle proof export in your browser: https://nahianakhtar.github.io/demos/tax-doc-verifier/
Best, Nahian Akhtar (New York, NY)
