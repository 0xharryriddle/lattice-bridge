#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Decode bridge submission bundle from arbitrary bytes.
    // On successful decode, also exercise the full verification path.
    if let Ok(bundle) = lattice_prover::bridge_bundle::BridgeSubmissionBundle::decode(data) {
        let _ = bundle.verify();
    }
});
