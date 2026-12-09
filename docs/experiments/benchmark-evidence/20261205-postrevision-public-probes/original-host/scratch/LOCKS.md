# Shared resource locks (this goal only)
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
- Any cargo build/test/check: `flock $L/build.lock flock -s $L/cpu.lock env CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUSTC_WRAPPER= TMPDIR=$PWD/$L cargo ... --offline --locked`
  (build.lock serialises compiles for RAM; shared cpu.lock lets compiles coexist but never with a timing run)
- Any timed/measured run (benchmarks, TLC, load tests, estimator): `flock -x $L/cpu.lock <command>`
  plus the orchestrator's explicit go-ahead.
- Never more than one rustc at a time; MemAvailable ~2.5 GB, swap exhausted. Stop before OOM.
