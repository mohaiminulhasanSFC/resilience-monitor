"""driftwatch - data drift detection for deployed decision models.

Compares current production data with a reference sample (typically the
training data) feature by feature, using the Population Stability Index and
the two-sample Kolmogorov-Smirnov test. Drift is an early warning of degraded
model quality, upstream data faults, or deliberate manipulation of inputs.

PSI is graded with the rule of thumb common in credit-risk practice:
below 0.10 stable, 0.10 to 0.25 moderate shift, above 0.25 significant shift.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from bisect import bisect_right
from typing import Dict, List, Optional, Sequence

WARN, ALERT = 0.10, 0.25


def psi(reference: Sequence[float], current: Sequence[float], bins: int = 10) -> float:
    """Population Stability Index using quantile bins of the reference sample."""
    if not reference or not current:
        raise ValueError("both samples must be non-empty")
    ref = sorted(reference)
    edges = sorted({ref[min(len(ref) - 1, int(len(ref) * i / bins))] for i in range(1, bins)})

    def shares(sample):
        counts = [0] * (len(edges) + 1)
        for v in sample:
            counts[bisect_right(edges, v)] += 1
        return [max(c / len(sample), 1e-4) for c in counts]  # floor avoids log(0)

    return sum((c - r) * math.log(c / r) for r, c in zip(shares(ref), shares(current)))


def ks_test(a: Sequence[float], b: Sequence[float]) -> Dict[str, float]:
    """Two-sample Kolmogorov-Smirnov statistic with an asymptotic p-value."""
    if not a or not b:
        raise ValueError("both samples must be non-empty")
    a, b = sorted(a), sorted(b)
    n, m = len(a), len(b)
    i = j = 0
    d = 0.0
    while i < n and j < m:
        x = min(a[i], b[j])
        while i < n and a[i] == x:
            i += 1
        while j < m and b[j] == x:
            j += 1
        d = max(d, abs(i / n - j / m))
    en = math.sqrt(n * m / (n + m))
    lam = (en + 0.12 + 0.11 / en) * d
    if lam < 1e-3:
        p = 1.0
    else:
        p = 2 * sum((-1) ** (k - 1) * math.exp(-2 * k * k * lam * lam) for k in range(1, 101))
    return {"statistic": d, "p_value": min(1.0, max(0.0, p))}


def compare(reference: Dict[str, List[float]], current: Dict[str, List[float]],
            bins: int = 10, warn: float = WARN, alert: float = ALERT) -> Dict:
    """Drift report for every feature present in both samples."""
    features = []
    for name in reference:
        if name not in current:
            continue
        ref, cur = reference[name], current[name]
        value = psi(ref, cur, bins)
        ks = ks_test(ref, cur)
        status = "drift" if value >= alert else "warn" if value >= warn else "ok"
        features.append({
            "feature": name, "psi": value, "ks_statistic": ks["statistic"],
            "ks_p_value": ks["p_value"], "status": status,
            "reference_mean": sum(ref) / len(ref), "current_mean": sum(cur) / len(cur),
        })
    if not features:
        raise ValueError("no shared numeric columns to compare")
    features.sort(key=lambda f: f["psi"], reverse=True)
    worst = "drift" if any(f["status"] == "drift" for f in features) else (
        "warn" if any(f["status"] == "warn" for f in features) else "ok")
    return {"status": worst, "thresholds": {"warn": warn, "alert": alert}, "features": features}


def read_numeric(path: str, columns: Optional[Sequence[str]] = None) -> Dict[str, List[float]]:
    """Read numeric columns of a CSV; non-numeric columns are skipped unless
    they were requested explicitly. Blank cells are ignored."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        names = list(columns) if columns else list(reader.fieldnames or [])
        missing = [c for c in names if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"columns not found in {path}: {missing}")
        data: Dict[str, List[float]] = {n: [] for n in names}
        bad = set()
        for row in reader:
            for n in names:
                cell = (row[n] or "").strip()
                if n in bad or not cell:
                    continue
                try:
                    data[n].append(float(cell))
                except ValueError:
                    if columns:
                        raise ValueError(f"column '{n}' in {path} is not numeric") from None
                    bad.add(n)
    return {n: v for n, v in data.items() if n not in bad and v}


def render(report: Dict) -> str:
    width = max(len(f["feature"]) for f in report["features"])
    lines = [f"overall: {report['status'].upper()}", "",
             f"{'feature':<{width}}  {'PSI':>7}  {'KS':>6}  {'p-value':>8}  "
             f"{'ref mean':>12}  {'cur mean':>12}  status"]
    for f in report["features"]:
        lines.append(f"{f['feature']:<{width}}  {f['psi']:>7.4f}  {f['ks_statistic']:>6.3f}  "
                     f"{f['ks_p_value']:>8.4f}  {f['reference_mean']:>12.4g}  "
                     f"{f['current_mean']:>12.4g}  {f['status']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="driftwatch", description=__doc__.split("\n\n")[0])
    p.add_argument("--reference", required=True, help="CSV of reference (training) data")
    p.add_argument("--current", required=True, help="CSV of recent production data")
    p.add_argument("--columns", help="comma-separated columns (default: all numeric)")
    p.add_argument("--bins", type=int, default=10)
    p.add_argument("--warn", type=float, default=WARN)
    p.add_argument("--alert", type=float, default=ALERT)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-drift", action="store_true",
                   help="exit with status 1 when any feature reaches the alert level")
    args = p.parse_args(argv)
    try:
        cols = args.columns.split(",") if args.columns else None
        report = compare(read_numeric(args.reference, cols), read_numeric(args.current, cols),
                         args.bins, args.warn, args.alert)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 1 if args.fail_on_drift and report["status"] == "drift" else 0


if __name__ == "__main__":
    raise SystemExit(main())
