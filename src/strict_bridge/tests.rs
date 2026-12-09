use super::*;
use openssl::{
    asn1::Asn1Object,
    pkey::{Id, PKey, Private},
    pkey_ctx::PkeyCtx,
    sign::Signer,
};
use std::sync::{Arc, Barrier};

fn keys() -> [PKey<Private>; 5] {
    let oid = Asn1Object::from_str("ML-DSA-65").unwrap();
    let mut ctx = PkeyCtx::new_id(Id::from_raw(oid.nid().as_raw())).unwrap();
    ctx.keygen_init().unwrap();
    std::array::from_fn(|_| ctx.keygen().unwrap())
}

fn config(keys: &[PKey<Private>; 5], epoch: u64) -> PolicyConfig {
    PolicyConfig {
        profile: PROFILE.into(),
        source_chain: [1; 32],
        destination_chain: [2; 32],
        source_amb: [3; 20],
        destination_gateway: [4; 20],
        epoch,
        external_finality_rule: "fixture-checkpoint".into(),
        setup_seed: [5; 32],
        setup_width: 40,
        max_opening_coefficient: 32768,
        committee_der_hex: keys
            .each_ref()
            .map(|k| hex::encode(k.public_key_to_der().unwrap())),
        header_hash: [6; 32],
        state_root: [7; 32],
    }
}

fn message(dst: &[u8; 32]) -> Vec<u8> {
    message_nonce(dst, 9)
}

fn message_nonce(dst: &[u8; 32], nonce: u64) -> Vec<u8> {
    use ethabi::{Token, ethereum_types::U256};
    ethabi::encode(&[Token::Tuple(vec![
        Token::Uint(nonce.into()),
        Token::Address([0x11; 20].into()),
        Token::Address([0x22; 20].into()),
        Token::Uint(U256::from_big_endian(dst)),
        Token::Uint(120000.into()),
        Token::Bytes(vec![0x35, 0x36, 0x37]),
    ])])
}

#[test]
fn abi_requires_original_six_field_tuple_and_full_width_destination() {
    let dst = [2; 32];
    let msg = message(&dst);
    assert_eq!(amb_nonce(&msg, &dst).unwrap()[31], 9);
    assert!(amb_nonce(&msg, &[3; 32]).is_err());
    for off in [0, 64, 96, 192, msg.len() - 1] {
        let mut altered = msg.clone();
        altered[off] ^= 1;
        assert!(amb_nonce(&altered, &dst).is_err(), "offset {off}");
    }
    assert!(amb_nonce(&msg[..msg.len() - 1], &dst).is_err());
    assert!(amb_nonce(&[msg, vec![0; 32]].concat(), &dst).is_err());
}

#[test]
fn quorum_binds_the_original_proofs_checkpoint_and_verifier_policy() {
    let k = keys();
    let config = config(&k, 4);
    let policy = Policy::new(&config).unwrap();
    let msg = message(&config.destination_chain);
    let stmt = policy.statement(&msg, 200).unwrap();
    let source = [0x53; 64];
    let signed = signing_message(&stmt, &source, b"original gkr", b"original fold");
    let sigs: Vec<_> = [0u8, 2, 4]
        .into_iter()
        .map(|i| {
            (
                i,
                Signer::new_without_digest(&k[i as usize])
                    .unwrap()
                    .sign_oneshot_to_vec(&signed)
                    .unwrap(),
            )
        })
        .collect();
    policy.committee.verify(&signed, &sigs).unwrap();
    assert!(policy.committee.verify(&signed, &sigs[..2]).is_err());
    for candidate in [
        signing_message(&stmt, &source, b"changed gkr", b"original fold"),
        signing_message(&stmt, &source, b"original gkr", b"changed fold"),
        signing_message(
            &policy.statement(&msg, 201).unwrap(),
            &source,
            b"original gkr",
            b"original fold",
        ),
    ] {
        assert!(policy.committee.verify(&candidate, &sigs).is_err());
    }
    let mut changed = config.clone();
    changed.state_root[0] ^= 1;
    let new_stmt = Policy::new(&changed).unwrap().statement(&msg, 200).unwrap();
    assert!(
        policy
            .committee
            .verify(
                &signing_message(&new_stmt, &source, b"original gkr", b"original fold"),
                &sigs
            )
            .is_err()
    );
    changed = config.clone();
    changed.committee_der_hex.swap(0, 1);
    assert_ne!(Policy::new(&changed).unwrap().id, policy.id);
    for unsupported in ["P128", "LB-STRICT-TENSOR-GOLDILOCKS-1"] {
        changed.profile = unsupported.into();
        assert!(Policy::new(&changed).is_err());
    }
}

// Exercise the storage transaction itself. Only the test module constructs the post-verification value.
#[test]
fn store_commits_once_and_rechecks_expiry_and_policy_under_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let k = keys();
    let cfg = config(&k, 4);
    let pol = Policy::new(&cfg).unwrap();
    let msg = message(&cfg.destination_chain);
    let statement = pol.statement(&msg, 100).unwrap();
    let ledger = Ledger::open(dir.path()).unwrap();
    ledger.install(&pol, None).unwrap();
    let claim = CheckedReceipt::new(&pol, &statement, b"signed proof identity", 3);
    assert!(ledger.record(&pol, &claim, || Ok(100)).is_err());
    let mut clock = [99, 100].into_iter();
    assert!(
        ledger
            .record(&pol, &claim, || Ok(clock.next().unwrap()))
            .is_err()
    );
    assert!(!ledger.receipt_path(&pol, &claim.key).exists());
    let barrier = Arc::new(Barrier::new(2));
    let winners = std::thread::scope(|scope| {
        (0..2)
            .map(|_| {
                let barrier = barrier.clone();
                let path = dir.path();
                let (pol, claim) = (&pol, &claim);
                scope.spawn(move || {
                    let other = Ledger::open(path).unwrap();
                    barrier.wait();
                    other.record(pol, claim, || Ok(99)).is_ok()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap() as usize)
            .sum::<usize>()
    });
    assert_eq!(winners, 1);
    let receipt_path = ledger.receipt_path(&pol, &claim.key);
    let recorded: Receipt = serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
    assert_eq!(recorded.statement, hex::encode(statement.id));
    assert_eq!(recorded.accepted_at, 99);
    let mut next = cfg.clone();
    next.epoch += 1;
    next.setup_seed[0] ^= 1;
    let new = Policy::new(&next).unwrap();
    assert!(ledger.install(&new, None).is_err());
    ledger.install(&new, Some(pol.active_id())).unwrap();
    assert!(ledger.install(&pol, Some(new.active_id())).is_err());
    let restarted = Ledger::open(dir.path()).unwrap();
    assert!(restarted.record(&pol, &claim, || Ok(90)).is_err());
    let new_stmt = new.statement(&msg, 400).unwrap();
    let new_claim = CheckedReceipt::new(&new, &new_stmt, b"different proof identity", 4);
    assert_eq!(claim.key, new_claim.key);
    assert!(restarted.record(&new, &new_claim, || Ok(100)).is_err());
    assert_eq!(
        std::fs::read(&receipt_path).unwrap(),
        serde_json::to_vec(&recorded).unwrap()
    );
}

#[test]
fn foreign_frames_never_install_policy_or_create_a_receipt() {
    use evm_relation::amb::synthetic_amb_storage_witness;
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path()).unwrap();
    let k = keys();
    let mut cfg = config(&k, 8);
    let msg = message(&cfg.destination_chain);
    let nonce = amb_nonce(&msg, &cfg.destination_chain).unwrap();
    let digest = Keccak256::digest(&msg).into();
    let (source, header, root) =
        synthetic_amb_storage_witness(&cfg.source_amb, &nonce, &digest).unwrap();
    source
        .verify(&header, &root, &cfg.source_amb, &nonce, &digest)
        .unwrap();
    // A genuine source inclusion under a *different* trusted checkpoint must not spend anything.
    cfg.state_root = root;
    cfg.header_hash = header;
    cfg.header_hash[0] ^= 1;
    let policy = Policy::new(&cfg).unwrap();
    ledger.install(&policy, None).unwrap();
    let mut env = Envelope {
        expiry: u64::MAX,
        message: &msg,
        source,
        layer1: b"gkr frame",
        layer2: b"fold frame",
        signatures: vec![],
    };
    let endorse = |bytes: &[u8]| {
        [0u8, 2, 4]
            .map(|i| {
                let mut signer = Signer::new_without_digest(&k[i as usize]).unwrap();
                (i, signer.sign_oneshot_to_vec(bytes).unwrap())
            })
            .into()
    };
    env.signatures = endorse(&policy.approval_bytes(&env).unwrap());
    let bytes = env.encode().unwrap();
    assert_eq!(Envelope::decode(&bytes).unwrap().encode().unwrap(), bytes);
    assert!(
        policy
            .accept(&bytes, &ledger)
            .unwrap_err()
            .to_string()
            .contains("header hash mismatch")
    );
    let original = env.source.clone();
    for field in 0..4 {
        match field {
            0 => env.source.header_rlp[0] ^= 1,
            1 => env.source.account_rlp[0] ^= 1,
            2 => env.source.account_proof[0][0] ^= 1,
            _ => env.source.storage_proof[0][0] ^= 1,
        }
        assert!(
            policy
                .accept(&env.encode().unwrap(), &ledger)
                .unwrap_err()
                .is::<pq_signing::committee::CommitteeError>()
        );
        env.source.clone_from(&original);
    }
    env.layer2 = b"a different frame";
    assert!(
        policy
            .accept(&env.encode().unwrap(), &ledger)
            .unwrap_err()
            .is::<pq_signing::committee::CommitteeError>()
    );
    env.expiry = 0;
    assert!(
        policy
            .accept(&env.encode().unwrap(), &ledger)
            .unwrap_err()
            .to_string()
            .contains("expired")
    );
    let mut legacy = bytes.clone();
    legacy[..8].copy_from_slice(b"LB-AMB-2");
    for bad in [
        legacy.as_slice(),
        &bytes[..bytes.len() - 1],
        &[bytes.as_slice(), &[0]].concat(),
    ] {
        assert!(Envelope::decode(bad).is_err());
    }
    let s = policy.statement(&msg, u64::MAX).unwrap();
    assert!(!ledger.receipt_path(&policy, &s.key).exists());

    // Even the largest installed research setup must refuse this authenticated AMB source.
    cfg.header_hash = header;
    cfg.epoch += 1;
    cfg.setup_width = 65_535;
    let valid = Policy::new(&cfg).unwrap();
    ledger.install(&valid, Some(policy.active_id())).unwrap();
    env.layer2 = b"fold frame";
    env.expiry = u64::MAX;
    env.signatures = endorse(&valid.approval_bytes(&env).unwrap());
    let err = valid.accept(&env.encode().unwrap(), &ledger).unwrap_err();
    assert!(
        err.to_string()
            .contains("installed folding setup admits at most"),
        "{err:#}"
    );
    assert!(!ledger.receipt_path(&valid, &s.key).exists());
}

// Child entry: re-executed by `ledger_publication_and_rotation_across_os_processes`.
// Each child opens its own Ledger in a fresh process and reports to `<dir>/<name>.out`.
#[test]
#[ignore = "child-process entry; driven by the cross-process test"]
fn ledger_process_child() {
    let Ok(dir) = std::env::var("LB_LEDGER_CHILD_DIR") else { return };
    let dir = std::path::PathBuf::from(dir);
    let name = std::env::var("LB_LEDGER_CHILD_NAME").unwrap();
    let action = std::env::var("LB_LEDGER_CHILD_ACTION").unwrap();
    let load = |epoch: u64| {
        let raw = std::fs::read(dir.join(format!("cfg-{epoch}.json"))).unwrap();
        Policy::new(&serde_json::from_slice::<PolicyConfig>(&raw).unwrap()).unwrap()
    };
    let ledger = Ledger::open(&dir.join("ledger")).unwrap();
    let (verb, arg) = action.split_once(':').unwrap();
    let arg: u64 = arg.parse().unwrap();
    let result = match verb {
        // record:<epoch*100+nonce>; children wait on one start file, then race.
        "record" => (|| {
            let pol = load(arg / 100);
            let stmt = pol.statement(&message_nonce(&[2; 32], arg % 100), 100)?;
            let claim = CheckedReceipt::new(&pol, &stmt, b"signed proof identity", 3);
            while !dir.join("go").exists() {
                std::thread::yield_now();
            }
            ledger.record(&pol, &claim, || Ok(99)).map(|r| r.replay_key)
        })(),
        // install:<new epoch>, compare-and-swap on the other epoch's pin.
        "install" => ledger.install(&load(arg), Some(load(9 - arg).active_id())).map(|()| String::new()),
        "read" => (|| {
            let pol = load(4);
            let key = pol.statement(&message_nonce(&[2; 32], arg), 100)?.key;
            let r: Receipt = serde_json::from_slice(&std::fs::read(ledger.receipt_path(&pol, &key))?)?;
            Ok(format!("{} {} {}", r.statement, r.accepted_at, r.active_pin))
        })(),
        other => panic!("unknown action {other}"),
    };
    let line = match result {
        Ok(v) => format!("{} ok {v}", std::process::id()),
        Err(e) => format!("{} err {e:#}", std::process::id()),
    };
    std::fs::write(dir.join(format!("{name}.out")), line).unwrap();
}

#[test]
fn ledger_publication_and_rotation_across_os_processes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("ledger")).unwrap();
    let k = keys();
    for epoch in [4u64, 5] {
        let c = config(&k, epoch);
        let mut seed = c.setup_seed;
        seed[0] ^= (epoch == 5) as u8;
        let cfg = serde_json::json!({
            "profile": c.profile, "source_chain": c.source_chain, "destination_chain": c.destination_chain,
            "source_amb": c.source_amb, "destination_gateway": c.destination_gateway, "epoch": c.epoch,
            "external_finality_rule": c.external_finality_rule, "setup_seed": seed,
            "setup_width": c.setup_width, "max_opening_coefficient": c.max_opening_coefficient,
            "committee_der_hex": c.committee_der_hex, "header_hash": c.header_hash,
            "state_root": c.state_root,
        });
        std::fs::write(dir.join(format!("cfg-{epoch}.json")), cfg.to_string()).unwrap();
    }
    let raw = std::fs::read(dir.join("cfg-4.json")).unwrap();
    let pol4 = Policy::new(&serde_json::from_slice::<PolicyConfig>(&raw).unwrap()).unwrap();
    Ledger::open(&dir.join("ledger")).unwrap().install(&pol4, None).unwrap();
    let exe = std::env::current_exe().unwrap();
    let spawn = |name: &str, action: &str| {
        std::process::Command::new(&exe)
            .args(["--exact", "strict_bridge::tests::ledger_process_child", "--ignored"])
            .args(["--test-threads=1", "-q"])
            .env("LB_LEDGER_CHILD_DIR", dir)
            .env("LB_LEDGER_CHILD_NAME", name)
            .env("LB_LEDGER_CHILD_ACTION", action)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let out = |name: &str| std::fs::read_to_string(dir.join(format!("{name}.out"))).unwrap();
    let race = |pairs: [(&str, &str); 2]| {
        let _ = std::fs::remove_file(dir.join("go"));
        let children: Vec<_> = pairs.iter().map(|(n, a)| spawn(n, a)).collect();
        std::thread::sleep(std::time::Duration::from_millis(500));
        std::fs::write(dir.join("go"), b"").unwrap();
        for mut c in children {
            assert!(c.wait().unwrap().success());
        }
        pairs.map(|(n, _)| out(n))
    };
    let sequential = |name: &str, action: &str| {
        assert!(spawn(name, action).wait().unwrap().success());
        out(name)
    };
    // A: same key, two processes, separate Ledger::open: exactly one publishes.
    let [a, b] = race([("race-a", "record:409"), ("race-b", "record:409")]);
    let pid = |l: &str| l.split(' ').next().unwrap().to_owned();
    assert_ne!(pid(&a), pid(&b));
    assert!(![pid(&a), pid(&b)].contains(&std::process::id().to_string()));
    assert_eq!([&a, &b].iter().filter(|l| l.contains(" ok ")).count(), 1, "{a} | {b}");
    assert!([&a, &b].iter().any(|l| l.contains("transfer already has a receipt")), "{a} | {b}");
    // A third process reads the published receipt.
    let read = sequential("reader", "read:9");
    assert!(read.contains(" ok ") && read.contains(" 99 "), "{read}");
    assert!(read.ends_with(&hex::encode(pol4.active_id())), "{read}");
    // B: control, distinct keys racing in two processes both publish.
    let [c, d] = race([("other-a", "record:410"), ("other-b", "record:411")]);
    assert!(c.contains(" ok ") && d.contains(" ok "), "{c} | {d}");
    // C: rotation in a fresh process; old epoch refused; replay survives rotation; no rollback.
    assert!(sequential("install5", "install:5").contains(" ok "));
    assert!(sequential("after-old", "record:409").contains("inactive checkpoint or policy"));
    assert!(sequential("after-new", "record:509").contains("transfer already has a receipt"));
    assert!(sequential("rollback", "install:4").contains("non-increasing epoch"));
    let names = ["race-a", "race-b", "reader", "other-a", "other-b"];
    let names = names.into_iter().chain(["install5", "after-old", "after-new", "rollback"]);
    let lines: Vec<_> = names.map(|n| format!("{n}: {}", out(n))).collect();
    println!("LEDGER-PROCESS-EVIDENCE parent_pid={}\n{}", std::process::id(), lines.join("\n"));
}

// Exports every authority intermediate for an external, independent reconstruction.
// Input: $LB_AUTH_VECTOR_DIR/input.json; output: out.json beside it. Nothing is signed or recorded.
#[test]
#[ignore = "evidence export; run explicitly with LB_AUTH_VECTOR_DIR"]
fn authority_vectors_export() {
    let Ok(dir) = std::env::var("LB_AUTH_VECTOR_DIR") else { return };
    let dir = std::path::PathBuf::from(dir);
    let input: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("input.json")).unwrap()).unwrap();
    let hexs = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let cfg: PolicyConfig = serde_json::from_value(input["policy"].clone()).unwrap();
    let pol = Policy::new(&cfg).unwrap();
    let message = hexs(&input["message_hex"]);
    let stmt = pol.statement(&message, input["expiry"].as_u64().unwrap()).unwrap();
    let s = &input["source"];
    let source = evm_relation::amb::AmbStorageWitness {
        header_rlp: hexs(&s["header_rlp"]),
        account_rlp: hexs(&s["account_rlp"]),
        account_proof: s["account_proof"].as_array().unwrap().iter().map(hexs).collect(),
        storage_proof: s["storage_proof"].as_array().unwrap().iter().map(hexs).collect(),
    };
    let layer1 = std::fs::read(input["layer1_path"].as_str().unwrap()).unwrap();
    let layer2 = hexs(&input["layer2_hex"]);
    let src = source_digest(&source);
    let preimage = signing_message(&stmt, &src, &layer1, &layer2);
    let [a, b, c, d, e] = pol.committee.public_keys();
    let mut wider = cfg.clone();
    wider.setup_width -= 5; // one decomposition block (DP::L) narrower, still admitted
    let out = serde_json::json!({
        "roster": hex::encode(hash(b"LB/committee/FIPS204-65-3of5/v1", &[a, b, c, d, e])),
        "namespace": hex::encode(pol.namespace),
        "relation_id": hex::encode(folding::strict::relation_id()),
        "setup_id": hex::encode(pol.setup.id()),
        "policy_id": hex::encode(pol.id),
        "active_id": hex::encode(pol.active_id()),
        "nonce": hex::encode(stmt.nonce),
        "message_hash": hex::encode(stmt.message_hash),
        "statement_id": hex::encode(stmt.id),
        "replay_key": hex::encode(stmt.key),
        "source_digest": hex::encode(src),
        "signing_preimage": hex::encode(&preimage),
        "layer1_bytes": layer1.len(),
        "policy_id_with_setup_width_minus_one": hex::encode(Policy::new(&wider).unwrap().id),
    });
    std::fs::write(dir.join("out.json"), serde_json::to_vec_pretty(&out).unwrap()).unwrap();
}
