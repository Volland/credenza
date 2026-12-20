//! S3 against the published vectors: w3c/vc-di-eddsa @ 07cb4c56 (eddsa-rdfc-2022) and
//! w3c/vc-di-quantum-resistant @ 7024c66e (mldsa65-rdfc-2024). Every intermediate step the
//! vectors publish is reproduced, so the JSON-LD + RDFC-1.0 stack is checked, not only signatures.
use s3_spike::{Signer, Suite, add_proof, hash_data, unsecured, verify_all};
use serde_json::Value;

fn json(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const ED: &str = "fixtures/vectors/eddsa-rdfc-2022";

#[test]
fn eddsa_rdfc_2022_intermediates_and_signature() {
    let read = |f: &str| std::fs::read_to_string(format!("{ED}/{f}")).unwrap();
    let doc = json(&read("unsigned.json"));
    let options = json(&read("proofConfigDataInt.json"));
    let hd = hash_data(Suite::EddsaRdfc2022, &doc, &options).unwrap();
    assert_eq!(hd.canonical_document, read("canonDocDataInt.txt"));
    assert_eq!(hd.canonical_proof_config, read("proofCanonDataInt.txt"));
    assert_eq!(hex(&hd.hash_data), read("combinedHashDataInt.txt").trim());

    let signed = json(&read("signedDataInt.json"));
    let results = verify_all(&signed);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1, Ok(Suite::EddsaRdfc2022));

    // Ed25519 is deterministic: the private key reproduces the published proofValue.
    let kp = json(&read("keyPair.json"));
    let sk = bs58::decode(&kp["privateKeyMultibase"].as_str().unwrap()[1..])
        .into_vec()
        .unwrap();
    assert_eq!(&sk[..2], &[0x80, 0x26], "ed25519-priv multicodec");
    let signer = Signer::Ed25519(ed25519_dalek::SigningKey::from_bytes(
        &sk[2..].try_into().unwrap(),
    ));
    assert_eq!(
        signer.multikey(),
        kp["publicKeyMultibase"].as_str().unwrap()
    );
    let created = options["created"].as_str().unwrap();
    let ours = add_proof(&doc, &signer, created).unwrap();
    assert_eq!(ours["proof"]["proofValue"], signed["proof"]["proofValue"]);
}

const QR: &str = "fixtures/vectors/mldsa65-rdfc-2024";

#[test]
fn mldsa65_rdfc_2024_intermediates_and_verification() {
    let read = |f: &str| std::fs::read_to_string(format!("{QR}/{f}")).unwrap();
    let signed = json(&read("signed-mldsa65-rdfc-2024.json"));
    let proof = signed["proof"].clone();
    let hd = hash_data(Suite::Mldsa65Rdfc2024, &unsecured(&signed), &proof).unwrap();
    assert_eq!(hd.canonical_document, read("transform-rdfc-sha384.txt"));
    assert_eq!(
        hd.canonical_proof_config,
        read("proofConfig-mldsa65-rdfc-2024.txt")
    );
    let combined = json(&read("hashing-combined.json"));
    assert_eq!(
        hex(&hd.hash_data),
        combined["mldsa65-rdfc-2024"].as_str().unwrap()
    );

    let results = verify_all(&signed);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1, Ok(Suite::Mldsa65Rdfc2024));
    let keys = json(&read("KeysMLDSA.json"));
    let vm = proof["verificationMethod"].as_str().unwrap();
    assert!(vm.contains(keys["mldsa65"]["publicKeyMultibase"].as_str().unwrap()));
}
