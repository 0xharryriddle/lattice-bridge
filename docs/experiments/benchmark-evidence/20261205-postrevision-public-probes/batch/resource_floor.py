"""From the repo root: read two hash-pinned public GKR JSON files; print bounds only."""

import hashlib
import json
from pathlib import Path


CAPTURE = Path("output/benchmark-evidence/20261204T173502Z-fgcs-closure/gkr/fips202")
PINS = {
    6: "351d6719bb185a24a064621440167f472333b3249f6377ddd2c4a09a6c3798eb",
    8: "f1d57221b8cd0c464a435438f5ca1fe437afb6d6edd5d06e073d5d453dd344b9",
}
# Counts from the exact adapter and the locked Goldilocks implementation, not Python sizes.
WORD, LIMB, NTT_COMPONENTS, EXTENSION_DEGREE = 8, 8, 8, 3
RING = NTT_COMPONENTS * EXTENSION_DEGREE * LIMB
ROW, TERM = 3 * WORD, RING + WORD
DIGITS, KEY_ROWS, MATRICES = 5, 4, 3
BITS, UNSIGNED_BITS = 61, (61, 30, 32)
RANGE = 1 + 2 * BITS
MULTIPLY = 8 + sum(UNSIGNED_BITS) + 2
RANGES_PER_ROUND, PRODUCTS_PER_ROUND = 11, 3
ROUND = RANGES_PER_ROUND * RANGE + PRODUCTS_PER_ROUND * MULTIPLY + 5 + 3
TERMS = 3 * (RANGES_PER_ROUND * (2 * BITS - 1) + PRODUCTS_PER_ROUND * sum(UNSIGNED_BITS))


def fixture(depth, pin):
    path = CAPTURE / f"r01-d{depth}/depth{depth}-basic/proof.bundle.json"
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != pin:
        raise ValueError(f"{path}: unexpected SHA-256 {digest}")
    layers = json.loads(raw)["proof"]["layer_proofs"]
    totals = [0, 0]
    for layer in layers:
        for i, key in enumerate(("phase1_proof", "phase2_proof")):
            phase = layer[key]
            count = len(phase["round_proofs"])
            if not count or count != len(phase["final_point"]):
                raise ValueError(f"{path}: expected nonempty phase with one point per round")
            totals[i] += count
    h, p, n = len(layers), 2 * len(layers), sum(totals)
    w = (ROUND * n + RANGE * (n - p) + 2 * RANGE * p + (3 * RANGE + MULTIPLY) * h
         + (4 * RANGE + 2 * MULTIPLY + 1) * (h - 1) + 1)
    width = DIGITS * w
    rows = 1 << (width - 1).bit_length()
    live = {
        "raw_witness": RING * w,
        "two_decomposed_witness_vectors": 2 * RING * width,
        "dense_commitment_key": KEY_ROWS * RING * width,
        "ccs_row_headers": MATRICES * ROW * rows,
        "counted_ccs_terms": TERM * TERMS * n,
    }
    return {
        "depth": depth, "public_proof": path.as_posix(), "sha256": digest,
        "gkr_layers": h, "nonempty_phases": p, "phase1_rounds": totals[0],
        "phase2_rounds": totals[1], "total_rounds": n,
        "witness_entries_lower_bound": w, "key_width_lower_bound": width,
        "ccs_rows_lower_bound": rows, "commitment_live_bytes_lower_bounds": live,
        "commitment_subtotal_bytes_lower_bound": sum(live.values()),
        "earlier_fhat_bytes_lower_bound_not_additive": EXTENSION_DEGREE * rows * RING,
    }


print(json.dumps({
    "scope": "Static payload floors for B=1 if the stated stage is reached; not measured RSS, wire bytes, or acceptance.",
    "assumptions": {
        "target": "x86-64", "usize_bytes": WORD, "goldilocks_limb_bytes": LIMB,
        "ntt_components": NTT_COMPONENTS, "extension_degree": EXTENSION_DEGREE,
        "ntt_or_coefficient_ring_bytes": RING, "sparse_row_header_bytes": ROW,
        "sparse_term_bytes_lower_bound": TERM, "decomposition_digits": DIGITS,
        "dense_key_rows": KEY_ROWS, "ccs_matrices": MATRICES,
        "ranged_scalar_entries": RANGE, "multiply_gadget_entries": MULTIPLY,
        "ranged_scalars_per_round": RANGES_PER_ROUND, "multiplications_per_round": PRODUCTS_PER_ROUND,
        "witness_entries_per_round_before_next_claim": ROUND, "counted_sparse_terms_per_round": TERMS,
    },
    "fixtures": [fixture(depth, pin) for depth, pin in PINS.items()],
}, indent=2))
