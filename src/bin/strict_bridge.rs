//! Operator-only local receipt validator. This command never signs or broadcasts.

use anyhow::Result;
use clap::{Parser, Subcommand};
use lattice_prover::strict_bridge::{Ledger, Policy};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Offline research bridge receipts under an externally pinned checkpoint")]
struct Args {
    /// Trusted authority JSON, NOT a file supplied by the sender.
    #[arg(long)]
    policy: PathBuf,
    /// Existing verifier-owned directory on a local filesystem.
    #[arg(long)]
    ledger: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Install an initial policy, or rotate to a higher epoch using the previous 64-byte pin.
    Install {
        #[arg(long)]
        previous: Option<String>,
    },
    /// Verify the original LB-AMB-3 bytes and atomically insert a receipt.
    Verify { packet: PathBuf },
}

fn main() -> Result<()> {
    let args = Args::parse();
    let policy = Policy::load(&args.policy)?;
    let ledger = Ledger::open(&args.ledger)?;
    match args.command {
        Command::Install { previous } => {
            let previous = previous
                .map(|v| {
                    let mut id = [0; 64];
                    hex::decode_to_slice(v, &mut id)?;
                    Ok::<_, hex::FromHexError>(id)
                })
                .transpose()?;
            ledger.install(&policy, previous)?;
            println!("{}", hex::encode(policy.active_id()));
        }
        Command::Verify { packet } => println!(
            "{}",
            serde_json::to_string(&policy.accept_file(&packet, &ledger)?)?
        ),
    }
    Ok(())
}
