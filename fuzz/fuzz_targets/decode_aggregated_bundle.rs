#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Decode aggregated proof bundle and set from arbitrary bytes.
    let _ = folding::AggregatedProofBundle::decode(data);
    let _ = folding::AggregatedProofBundleSet::decode(data);
});
