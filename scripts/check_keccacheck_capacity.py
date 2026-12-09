#!/usr/bin/env python3
"""Price symbolic Keccak totals and report their coordinate-capacity ratios.

Exit 1 if any assumed coordinate count is not strictly below the sizing cap.
This comparison is not a protocol acceptance decision.
"""

from __future__ import annotations

import argparse
import csv
import json
from dataclasses import dataclass
from pathlib import Path


SCOPE = (
    "K counts assumed full Keccak-f permutations, not measured fixture work. "
    "The coordinate ratio is a sizing heuristic, not an observed norm, a native circuit "
    "measurement, or evidence of P128 security."
)


@dataclass(frozen=True)
class CapacityRow:
    profile: str
    permutations: int
    cost_unit: str
    total_cost: int
    message_coordinates: int
    capacity: int
    coordinate_capacity_ratio: float
    below_capacity: bool


def capacity(ring_degree: int, modulus_bits: int, decomposition_base: int) -> int:
    # Bound the public shift and sizing counts before allocating integers or reporting float ratios.
    if not 1 <= modulus_bits <= 1024:
        raise ValueError("--modulus-bits must be between 1 and 1024")
    if not 1 <= ring_degree < 2**64:
        raise ValueError("--ring-degree must be a positive 64-bit count")
    if decomposition_base < 2:
        raise ValueError("--decomposition-base must be at least 2")
    cap = ring_degree * (1 << modulus_bits) // (2 * decomposition_base)
    if cap == 0:
        raise ValueError("the selected parameters give zero integer coordinate capacity")
    return cap


def build_rows(
    *,
    ring_degree: int,
    modulus_bits: int,
    decomposition_base: int,
    coordinates_per_constraint: int,
) -> list[CapacityRow]:
    if not 1 <= coordinates_per_constraint < 2**64:
        raise ValueError("--coordinates-per-constraint must be a positive 64-bit count")
    cap = capacity(ring_degree, modulus_bits, decomposition_base)

    def priced(profile: str, k: int, unit: str, total: int) -> CapacityRow:
        coordinates = total * coordinates_per_constraint
        return CapacityRow(profile=profile, permutations=k, cost_unit=unit, total_cost=total,
                           message_coordinates=coordinates, capacity=cap,
                           coordinate_capacity_ratio=coordinates / cap, below_capacity=coordinates < cap)

    rows = [priced("raw-bitsliced", k, "product-equivalents", 155_136 * k) for k in (1, 40)]
    for k in (1, 40, 48):
        rows.append(priced("keccacheck-cost-model", k, "modeled constraints", (3_800 * k) // 10 + 50_000))
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ring-degree", type=int, default=4096)
    parser.add_argument("--modulus-bits", type=int, default=61)
    parser.add_argument("--decomposition-base", type=int, default=2**32)
    parser.add_argument("--coordinates-per-constraint", type=int, default=16,
                        help="assumed coordinates per raw product-equivalent or modeled constraint")
    parser.add_argument("--out-dir", type=Path, default=Path("output/keccacheck-capacity"),
                        help="destination for new reports; existing reports are not overwritten")
    args = parser.parse_args()

    try:
        rows = build_rows(
            ring_degree=args.ring_degree,
            modulus_bits=args.modulus_bits,
            decomposition_base=args.decomposition_base,
            coordinates_per_constraint=args.coordinates_per_constraint,
        )
    except ValueError as exc:
        parser.error(str(exc))

    json_path = args.out_dir / "keccacheck_capacity.json"
    csv_path = args.out_dir / "keccacheck_capacity.csv"
    readme_path = args.out_dir / "README.md"
    if any(path.exists() or path.is_symlink() for path in (json_path, csv_path, readme_path)):
        parser.error("refusing to overwrite existing output; choose a fresh --out-dir")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    records = [vars(r) for r in rows]
    payload = {
        "evidence_kind": "symbolic_coordinate_sizing",
        "scope": SCOPE,
        "ring_degree": args.ring_degree,
        "modulus_bits": args.modulus_bits,
        "decomposition_base": args.decomposition_base,
        "coordinates_per_cost_unit": args.coordinates_per_constraint,
        "capacity": rows[0].capacity,
        "rows": records,
    }
    report = json.dumps(payload, indent=2)
    with json_path.open("x", encoding="utf-8") as fp:
        print(report, file=fp)

    with csv_path.open("x", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=records[0].keys())
        writer.writeheader()
        writer.writerows(records)

    with readme_path.open("x", encoding="utf-8") as fp:
        print("# Symbolic Keccak coordinate sizing\n", file=fp)
        print(SCOPE, file=fp)
        print(f"\nAssume {args.coordinates_per_constraint} coordinates per cost unit. "
              f"For d={args.ring_degree}, q_bits={args.modulus_bits}, beta={args.decomposition_base}, "
              f"M_cap = floor(d * 2^q_bits / (2 * beta)) = {rows[0].capacity:,}.", file=fp)
        print("\nRaw: 155,136 product-equivalents per permutation. "
              "Keccacheck-style: floor(3,800 * K / 10) + 50,000 constraints for the entire batch.\n", file=fp)
        print("| Profile | K | Total cost | Cost unit | Coordinates (m) | Coordinate ratio (m/M_cap) |", file=fp)
        print("|---|---:|---:|---|---:|---:|", file=fp)
        for r in rows:
            print(f"| {r.profile} | {r.permutations} | {r.total_cost:,} | {r.cost_unit} | "
                  f"{r.message_coordinates:,} | {r.coordinate_capacity_ratio:.6e} |", file=fp)

    print(report)
    return 0 if all(r.below_capacity for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
