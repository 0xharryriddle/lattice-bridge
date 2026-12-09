//! Deterministic research fixture generator; a fixture is not a verified transfer.
//!
//! Generates deterministic witnesses for all message types (basic, token, exit)
//! at specified depths and writes them as JSON fixture files with SHA-256 manifests.
//!
//! Usage:
//!   cargo run -p evm-relation-bench --bin bridge_witness_gen -- \
//!     --depths 6,8 --out output/publication-evidence/<ts>/bridge-full/
//!
//! Defaults: depths=6,8, out=output/publication-evidence/<ts>/bridge-full/

use std::fs;
use std::path::PathBuf;

use evm_relation::fixture::write_fixture;
use serde::Serialize;

#[derive(Serialize)]
struct ManifestEntry {
    filename: String,
    sha256: String,
    size_bytes: u64,
    scenario: String,
    depth: usize,
    seed: u64,
}

fn manifest_digest(mut input: impl std::io::Read) -> std::io::Result<(String, u64)> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    let size = std::io::copy(&mut input, &mut hash)?;
    Ok((hex::encode(hash.finalize()), size))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mut depths: Vec<usize> = vec![6, 8];
    let mut out_root: Option<PathBuf> = None;
    let mut scenarios: Vec<String> = vec!["basic".into(), "token".into(), "exit".into()];

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--depths" => {
                depths = args[i + 1]
                    .split(',')
                    .filter_map(|s| s.trim().parse().ok())
                    .filter(|&n| n > 0)
                    .collect();
                i += 2;
            }
            "--out" => {
                out_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--scenarios" => {
                scenarios = args[i + 1]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .collect();
                i += 2;
            }
            _ => {
                eprintln!(
                    "Usage: bridge_witness_gen [--depths 6,8] [--out <dir>] [--scenarios basic,token,exit]"
                );
                std::process::exit(1);
            }
        }
    }

    let out_dir = out_root.unwrap_or_else(|| {
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
        PathBuf::from(format!("output/publication-evidence/{}/bridge-full", ts))
    });
    fs::create_dir_all(&out_dir)?;

    // Write git metadata
    let git_rev = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()?
            .stdout,
    )
    .trim()
    .to_string();
    fs::write(out_dir.join("git.txt"), format!("commit: {}\n", git_rev))?;

    // Generate fixtures for each scenario × depth
    let mut manifest: Vec<ManifestEntry> = Vec::new();

    for scenario in &scenarios {
        for &depth in &depths {
            let seed: u64 = match scenario.as_str() {
                "basic" => 0,
                "token" => 100,
                "exit" => 200,
                _ => 0,
            };
            let path = write_fixture(scenario, seed, depth, &out_dir)?;
            let (sha, size) = manifest_digest(fs::File::open(&path)?)?;
            let filename = path.file_name().unwrap().to_string_lossy().to_string();
            println!(
                "  ✅ {}/depth={} → {} ({} bytes)",
                scenario, depth, filename, size
            );
            manifest.push(ManifestEntry {
                filename,
                sha256: sha,
                size_bytes: size,
                scenario: scenario.clone(),
                depth,
                seed,
            });
        }
    }

    // Write manifest
    let manifest_path = out_dir.join("manifest.index.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    println!("\n✅ Manifest written: {}", manifest_path.display());
    println!("✅ Total fixtures: {}", manifest.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn manifest_digest_uses_sha256_of_exact_bytes() {
        let (hash, size) = super::manifest_digest(&b"abc"[..]).unwrap();
        assert_eq!(size, 3);
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
