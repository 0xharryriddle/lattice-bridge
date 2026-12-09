//! Build script
//!
//! This script uses vergen to generate version information at build time.

use vergen_git2::{Emitter, Git2Builder};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate version information
    let git2 = Git2Builder::default().describe(true, false, None).build()?;

    Emitter::default().add_instructions(&git2)?.emit()?;

    // Set custom version environment variable (optional)
    if let Ok(version) = std::env::var("RELAY_SHORT_VERSION") {
        println!("cargo:rustc-env=LATTICE_BRIDGE_FULL_VERSION_0={}", version);
    } else {
        // Use cargo version as fallback
        let version = env!("CARGO_PKG_VERSION");
        println!("cargo:rustc-env=LATTICE_BRIDGE_FULL_VERSION_0={}", version);
    }

    Ok(())
}
