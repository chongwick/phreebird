#!/usr/bin/env python3
"""Score and classify records/*.json using the super-increasing weighted sum.

Computes:
    S = (10 / W) * (w_rel * r + w_rec * p_rec + w_rd * p_rd + w_wr * p_wr)
where (w_rel, w_rec, w_rd, w_wr) = (1, 2, 4, 8) and W = 15, and maps S to:
    - Low      (S < 1.0)
    - Medium   (1.0 <= S < 3.0)
    - High     (3.0 <= S < 5.5)
    - Critical (S >= 5.5)

Usage:
    python3 score_records.py [<id> ...] [--records-dir records] [--json]
"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

PHREEBIRD_ROOT = Path(__file__).resolve().parent
RECORDS_DIR = PHREEBIRD_ROOT / "records"

W_REL = 1
W_REC = 2
W_RD = 4
W_WR = 8
W_TOTAL = W_REL + W_REC + W_RD + W_WR  # 15


@dataclass(frozen=True)
class RecordScore:
    """Computed severity score and primitive breakdown for a bug record."""

    id: str
    score: float
    tier: str
    trigger_rate: float
    reclaim_proven: bool
    read_proven: bool
    write_proven: bool


def severity_tier(score: float) -> str:
    """Map a numeric score S in [0, 10] to its severity tier."""
    if score < 1.0:
        return "Low"
    if score < 3.0:
        return "Medium"
    if score < 5.5:
        return "High"
    return "Critical"


def compute_score(
    trigger_rate: float,
    reclaim_proven: bool,
    read_proven: bool,
    write_proven: bool,
) -> float:
    """Compute the super-increasing weighted sum S in [0.0, 10.0]."""
    r = max(0.0, min(1.0, float(trigger_rate)))
    raw = (
        W_REL * r
        + W_REC * int(bool(reclaim_proven))
        + W_RD * int(bool(read_proven))
        + W_WR * int(bool(write_proven))
    )
    return (10.0 / W_TOTAL) * raw


def score_record(record: dict[str, Any], fallback_id: str = "") -> RecordScore:
    """Extract oracle/reproduction flags from a record dict and score it."""
    bug_id = str(record.get("id") or fallback_id)
    asan = record.get("reproduction", {}).get("asan", {})
    trigger_rate = asan.get("trigger_rate")
    r = float(trigger_rate) if isinstance(trigger_rate, (int, float)) else 0.0

    p_rec = bool(record.get("reclamation", {}).get("proven"))
    p_rd = bool(record.get("arbitrary_read", {}).get("proven"))
    p_wr = bool(record.get("arbitrary_write", {}).get("proven"))

    s = compute_score(r, p_rec, p_rd, p_wr)
    return RecordScore(
        id=bug_id,
        score=round(s, 4),
        tier=severity_tier(s),
        trigger_rate=r,
        reclaim_proven=p_rec,
        read_proven=p_rd,
        write_proven=p_wr,
    )


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("ids", nargs="*", help="optional bug IDs (default: all records/*.json)")
    ap.add_argument("--records-dir", type=Path, default=RECORDS_DIR)
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = ap.parse_args()

    if args.ids:
        paths = [args.records_dir / f"{bid}.json" for bid in args.ids]
    else:
        paths = sorted(args.records_dir.glob("*.json"))

    results: list[RecordScore] = []
    for p in paths:
        if not p.is_file():
            raise SystemExit(f"error: record not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        results.append(score_record(data, fallback_id=p.stem))

    results.sort(key=lambda item: (-item.score, item.id))

    if args.json:
        print(json.dumps([asdict(item) for item in results], indent=2))
        return 0

    print(f"{'ID':<8} {'Score':>6}  {'Tier':<9} {'r':>5}  {'rec':>3}  {'rd':>3}  {'wr':>3}")
    print("-" * 46)
    tier_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for item in results:
        tier_counts[item.tier] += 1
        print(
            f"{item.id:<8} {item.score:6.2f}  {item.tier:<9} "
            f"{item.trigger_rate:5.2f}  "
            f"{'yes' if item.reclaim_proven else 'no':>3}  "
            f"{'yes' if item.read_proven else 'no':>3}  "
            f"{'yes' if item.write_proven else 'no':>3}"
        )

    summary = ", ".join(f"{tier}={count}" for tier, count in tier_counts.items())
    print(f"\nTotal: {len(results)} ({summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
