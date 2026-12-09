use anyhow::{Context, Result};
use std::env;
use std::process::Command;

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        anyhow::bail!("Usage: publication_report <bundle_dir>");
    }
    let bundle = &args[1];

    let status = Command::new("python3")
        .arg("scripts/generate_publication_summary.py")
        .arg(bundle)
        .status()
        .with_context(|| "failed to spawn python3")?;

    if !status.success() {
        anyhow::bail!(
            "Python summary script failed: exit code {:?}",
            status.code()
        );
    }

    println!("Publication summary generated");
    Ok(())
}
