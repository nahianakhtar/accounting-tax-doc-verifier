"""Vercel Python Serverless entrypoint for accounting-tax-doc-verifier."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from tax_verifier.server import make_handler  # noqa: E402

handler = make_handler(
    stripe_secret=os.environ.get("STRIPE_WEBHOOK_SECRET", ""),
    polar_secret=os.environ.get("POLAR_WEBHOOK_SECRET", ""),
)
