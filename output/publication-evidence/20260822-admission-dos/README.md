# Admission DoS re-run 2026-08-22 (with replay lock + fixed workloads)

Supersedes the fabricated-label CSV in docs/results/admission_dos.csv.
This run is measured on code with:
- replay-domain lock (I2) active in http_prover_node (commit this session)
- rlp-bomb / high-entropy workloads now send Content-Type: application/json
  so payloads reach the JSON decoder instead of being short-circuited by
  axum's 415 Unsupported Media Type (the old run's "DECODE_FAIL"/"RLP_NESTING"
  labels were actually 415s)
- admission-metrics feature FIXED (was broken: missing imports under cfg;
  scripts/run_admission_dos.sh could not have produced server-side data)

## Measured results (16-way concurrent, 10 s per workload)

| Workload | Total | Accepted | Rejected | Dominant reject |
|----------|-------|----------|----------|-----------------|
| valid-but-expensive-depth8 | 13,184 | 7,962 (200) | 5,222 (503 queue_timeout) | QUEUE_TIMEOUT |
| rlp-bomb-malformed | 192,409 | 0 | 192,409 (422 decode fail) | DESERIALIZE_422 |
| high-entropy-random | 32,930 | 0 | 32,930 (400 bad request) | DESERIALIZE_400 |
| replay-payload | 178,828 | 1 (200 first) | 178,827 (409 REPLAY_DOMAIN) | REPLAY_DOMAIN |
| saturated-partition | 14,638 | 14,136 (200) | 502 (503 queue_full) | QUEUE_FULL |
| oversized-proof | 16,971 | 0 | 6,983 (413) + 9,988 conn-reset | PAYLOAD_TOO_LARGE |

Server-side metrics JSONL: 2,718,541 requests recorded;
reject reasons payload_oversized=50,412, queue_timeout=17,436.

## Key differences vs the paper's Table admission-dos

1. REPLAY_DOMAIN is now REAL: exactly one accept then absorbing 409s under a
   178k-request flood. The old table claimed 24,330 accepts of identical replays.
2. RLP bombs are rejected at JSON deserialisation (422), not at an "iterative
   RLP cursor" - the service's HTTP layer speaks JSON; RLP decoding happens on
   witness bytes after structural validation, not at admission.
3. There is no p99 CPU metric (the kernel does not expose per-request CPU);
   that column was fabricated in the old table and is omitted here.
