# Fuzz Targets

This directory contains `cargo-fuzz` targets for high-risk decode/parse
surfaces in the Layer 2 and bridge artifact boundaries.

## Targets

- `decode_aggregated_bundle`:
  fuzzes `AggregatedProofBundle::decode` and
  `AggregatedProofBundleSet::decode`.
- `parse_bridge_binary_proof`:
  fuzzes `BridgeBinaryProofLayout::parse`.
- `decode_bridge_submission_bundle`:
  fuzzes `BridgeSubmissionBundle::decode`.
- `decode_pq_signed_bridge_submission` (M10 WS-4/WS-7):
  fuzzes `PqSignedBridgeSubmissionBundle::decode`.
  Compiled with `--features pq-signing`.

## Run

Install cargo-fuzz once:

```bash
cargo install cargo-fuzz
```

Toolchain note:

- The standalone fuzz crate tracks its own `Cargo.lock` for compatibility with
  the repository's pinned Rust toolchain. CI checks it with `--locked`.

Run each target from the repository root:

```bash
cargo fuzz run decode_aggregated_bundle --manifest-path fuzz/Cargo.toml
cargo fuzz run parse_bridge_binary_proof --manifest-path fuzz/Cargo.toml
cargo fuzz run decode_bridge_submission_bundle --manifest-path fuzz/Cargo.toml
cargo fuzz run decode_pq_signed_bridge_submission --manifest-path fuzz/Cargo.toml
```
