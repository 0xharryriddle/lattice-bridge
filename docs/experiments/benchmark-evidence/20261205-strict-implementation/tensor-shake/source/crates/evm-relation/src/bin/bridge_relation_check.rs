//! Bridge relation IR builder CLI.
//!
//! Reads a fixture manifest (JSON) from a file or stdin, generates the
//! deterministic witness, builds the intermediate representation (IR), and
//! serializes the IR to stdout as JSON. Exits non-zero on failure.
//!
//! Usage:
//!   bridge_relation_check <fixture.json>   # read from file
//!   bridge_relation_check                  # read from stdin
//!
//! The fixture JSON schema:
//! {
//!   "seed": 0,
//!   "variant": "basic"
//! }

use evm_relation::{
    ir::BridgeRelationIr,
    relation::{RelationConfig, build_bridge_relation},
};
use serde::{Deserialize, Serialize};
use std::env;
use std::io::{self, Read};

/// Minimal fixture manifest — matches `BridgeFixture` fields.
#[derive(Debug, Deserialize, Serialize)]
struct FixtureManifest {
    seed: u64,
    variant: String,
    #[serde(default = "default_depth")]
    depth: usize,
}

fn default_depth() -> usize {
    6
}

fn main() {
    // 1. Read JSON input
    let json_str = if let Some(path) = env::args().nth(1) {
        std::fs::read_to_string(path).expect("failed to read fixture file")
    } else {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .expect("failed to read stdin");
        buf
    };

    // 2. Parse manifest
    let manifest: FixtureManifest = serde_json::from_str(&json_str).expect("invalid fixture JSON");

    // 4. Build IR
    let fixture = evm_relation::fixture::BridgeFixture {
        seed: manifest.seed,
        variant: manifest.variant,
        depth: manifest.depth,
    };
    let config = RelationConfig::default();
    let ir: BridgeRelationIr =
        build_bridge_relation(&fixture, &config).expect("build_bridge_relation failed");

    // 5. Serialize IR to stdout
    let out = serde_json::to_string_pretty(&ir).expect("serialization failed");
    println!("{}", out);
}
