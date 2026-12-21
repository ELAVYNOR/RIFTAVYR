"""Offline QITO comparisons. Use --quick for the two original samples."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SAMPLES = [
    "endpoint /api/users?id=42 role=admin status=200\n" * 100,
    "endpoint /item?id=1 payload=' OR 1=1-- db_error=mysql\n" * 60,
]

CASES = [
    ("xss_reflected", "xss", "endpoint /search?q=x param=q reflected=<script>alert(1)</script> status=200"),
    ("xss_stored", "xss", "endpoint /comment param=body stored_payload=<img onerror=alert(1)> status=200"),
    ("sqli_error", "sqli", "endpoint /item?id=1 param=id payload=' OR 1=1-- db_error=mysql status=500"),
    ("sqli_time", "sqli", "endpoint /item?id=1 param=id payload=SLEEP(5) delay_ms=5010 status=200"),
    ("ssrf_internal", "ssrf", "endpoint /fetch?url=x param=url target=http://169.254.169.254/latest status=200"),
    ("idor_cross_user", "idor", "endpoint /api/orders/1002 object_id=1002 role=user owner=user1 status=200"),
    ("auth_bypass", "auth", "endpoint /login session=anon transition=authenticated status=302"),
    ("authz_privesc", "authz", "endpoint /admin/users/7 role=user permission=delete status=403"),
    ("business_logic", "", "endpoint /checkout price=-100 quantity=999 total=-9900 status=200"),
    ("api_exposure", "", "endpoint /api/v1/users param=api_key field=ssn status=200"),
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="Run the two-sample comparison")
    args = parser.parse_args(argv)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from qito.benchmark import benchmark

    if args.quick:
        print(json.dumps(benchmark(SAMPLES, input_price_per_1m=5.0), indent=2, default=str))
        return 0

    from qito.gateway import optimize_prompt

    rows, failed = [], []
    for name, focus, text in CASES:
        repeated = (text + "\n") * 50
        out, stats = optimize_prompt(repeated, model="gpt-4o", focus=focus, stage="benchmark")
        critical = [word for word in text.split() if "=" in word or word.startswith("/")]
        missing = [word for word in critical if word not in out]
        if missing:
            failed.append((name, missing))
        rows.append({"case": name, "saved_tokens": stats.get("saved_tokens", 0), "missing_evidence": missing})

    aggregate = benchmark([text * 50 for _, _, text in CASES], input_price_per_1m=5.0)
    print(json.dumps({"cases": rows, "aggregate": aggregate, "quality_failures": failed}, indent=2, default=str))
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
