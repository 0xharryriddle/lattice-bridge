#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Decode PQ-signed bridge submission bundle from arbitrary bytes.
    // This exercises the M10 WS-4 PQ-signed envelope decode path.
    // On successful decode, also exercise the verification path and
    // signature_calldata_gas accessor.
    if let Ok(signed) = lattice_prover::bridge_bundle::PqSignedBridgeSubmissionBundle::decode(data)
    {
        // Verify exercises: inner bundle binding check + PQ signature check
        let _ = signed.verify();
        // Gas accounting accessor
        let _gas = signed.signature_calldata_gas;
    }
});
