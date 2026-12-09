use serde_json::json;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::Write;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut out_dir = None;
    let mut all = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--all-publication-fixtures" => {
                all = true;
            }
            "--out" => {
                i += 1;
                out_dir = Some(&args[i]);
            }
            _ => {
                eprintln!("Unknown arg: {}", args[i]);
                std::process::exit(1);
            }
        }
        i += 1;
    }
    if !all {
        eprintln!("Missing required flag: --all-publication-fixtures");
        std::process::exit(1);
    }
    let out_dir = match out_dir {
        Some(d) => d,
        None => {
            eprintln!("Missing required --out <dir>");
            std::process::exit(1);
        }
    };

    fs::create_dir_all(out_dir).expect("create output dir");

    let src_dir = "fixtures/evm-bridge";
    let entries = fs::read_dir(src_dir).expect("read source fixtures dir");

    let mut manifest = Vec::new();

    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_file() {
            if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                if ext == "json" {
                    let filename = entry.file_name().into_string().unwrap();
                    let data = fs::read(&path).expect("read fixture file");
                    let dest_path = format!("{}/{}", out_dir, filename);
                    fs::write(&dest_path, &data).expect("write copy");
                    let mut hasher = Sha256::new();
                    hasher.update(&data);
                    let result = hasher.finalize();
                    let hex = result
                        .iter()
                        .map(|b| format!("{:02x}", b))
                        .collect::<String>();
                    manifest.push(json!({
                        "filename": filename,
                        "sha256": hex,
                        "size_bytes": data.len()
                    }));
                }
            }
        }
    }

    let manifest_path = format!("{}/manifest.index.json", out_dir);
    let manifest_json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
    let mut file = fs::File::create(&manifest_path).expect("create manifest");
    file.write_all(manifest_json.as_bytes())
        .expect("write manifest");

    println!("Generated {} fixtures with manifest", manifest.len());
}
