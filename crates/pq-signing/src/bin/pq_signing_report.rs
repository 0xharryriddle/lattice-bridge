use pq_signing::{
    verify_signature, worst_case_signature_calldata_gas, DilithiumSigner, PqAlgorithm,
    SPHINCSSigner,
};
use std::{env, fs, path::PathBuf};

struct Row {
    algorithm: PqAlgorithm,
    public_key_bytes: usize,
    signature_bytes: usize,
    worst_case_calldata_gas: u64,
    verifies: bool,
    rejects_mutated_message: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("output/pq-signing/latest"));
    fs::create_dir_all(&out_dir)?;

    let rows = vec![row_for_dilithium(), row_for_sphincs()];

    let json = render_json(&rows);
    let csv = render_csv(&rows);
    let readme = render_readme(&rows);

    fs::write(out_dir.join("pq-signing-report.json"), &json)?;
    fs::write(out_dir.join("pq-signing-report.csv"), &csv)?;
    fs::write(out_dir.join("README.md"), &readme)?;

    println!("{}", json);
    Ok(())
}

fn row_for_dilithium() -> Row {
    let signer = DilithiumSigner::from_seed(b"pq-signing-report-dilithium");
    let message = b"latticeguard pq signing report message";
    let signature = signer.sign_envelope(message);
    Row {
        algorithm: PqAlgorithm::Dilithium3,
        public_key_bytes: signer.public_key().as_bytes().len(),
        signature_bytes: signature.as_bytes().len(),
        worst_case_calldata_gas: worst_case_signature_calldata_gas(PqAlgorithm::Dilithium3),
        verifies: verify_signature(signer.public_key(), message, &signature).is_ok(),
        rejects_mutated_message: verify_signature(signer.public_key(), b"mutated", &signature)
            .is_err(),
    }
}

fn row_for_sphincs() -> Row {
    let signer = SPHINCSSigner::from_seed(b"pq-signing-report-sphincs");
    let message = b"latticeguard pq signing report message";
    let signature = signer.sign_envelope(message);
    Row {
        algorithm: PqAlgorithm::SphincsSha2_128s,
        public_key_bytes: signer.public_key().as_bytes().len(),
        signature_bytes: signature.as_bytes().len(),
        worst_case_calldata_gas: worst_case_signature_calldata_gas(PqAlgorithm::SphincsSha2_128s),
        verifies: verify_signature(signer.public_key(), message, &signature).is_ok(),
        rejects_mutated_message: verify_signature(signer.public_key(), b"mutated", &signature)
            .is_err(),
    }
}

fn render_json(rows: &[Row]) -> String {
    let body = rows
        .iter()
        .map(|row| {
            format!(
                "    {{\n      \"algorithm\": \"{}\",\n      \"public_key_bytes\": {},\n      \"signature_bytes\": {},\n      \"worst_case_calldata_gas\": {},\n      \"verifies\": {},\n      \"rejects_mutated_message\": {}\n    }}",
                algorithm_name(row.algorithm),
                row.public_key_bytes,
                row.signature_bytes,
                row.worst_case_calldata_gas,
                row.verifies,
                row.rejects_mutated_message
            )
        })
        .collect::<Vec<_>>()
        .join(",\n");
    format!(
        "{{\n  \"status\": \"deterministic-api-harness-not-native-crypto\",\n  \"rows\": [\n{}\n  ]\n}}",
        body
    )
}

fn render_csv(rows: &[Row]) -> String {
    let mut out = String::from(
        "algorithm,public_key_bytes,signature_bytes,worst_case_calldata_gas,verifies,rejects_mutated_message\n",
    );
    for row in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{}\n",
            algorithm_name(row.algorithm),
            row.public_key_bytes,
            row.signature_bytes,
            row.worst_case_calldata_gas,
            row.verifies,
            row.rejects_mutated_message
        ));
    }
    out
}

fn render_readme(rows: &[Row]) -> String {
    let mut out = String::from(
        "# PQ Signing Evidence\n\nThis report validates the M10 WS-4 deterministic PQ-signing API harness. It verifies typed key/signature envelopes, fail-closed mutation rejection, and calldata gas accounting. It is not yet evidence of native Dilithium/SPHINCS+ cryptography.\n\n| Algorithm | Public key bytes | Signature bytes | Worst-case calldata gas | Verifies | Mutated message rejected |\n|---|---:|---:|---:|---|---|\n",
    );
    for row in rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            algorithm_name(row.algorithm),
            row.public_key_bytes,
            row.signature_bytes,
            row.worst_case_calldata_gas,
            row.verifies,
            row.rejects_mutated_message
        ));
    }
    out
}

fn algorithm_name(algorithm: PqAlgorithm) -> &'static str {
    match algorithm {
        PqAlgorithm::Dilithium3 => "dilithium3",
        PqAlgorithm::SphincsSha2_128s => "sphincs-sha2-128s",
    }
}
