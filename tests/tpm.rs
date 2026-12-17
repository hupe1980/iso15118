//! ISO 15118-20 contract keys for an EVCC with TPM 2.0 (§7.9.2.5.3).
//!
//! The outer duplication wrapper is checked two ways: byte for byte against an
//! independent implementation (`scripts/lib/iso20_crypto.py`, OpenSSL-backed),
//! here; and by a TPM — `swtpm` imports what the crate seals and signs with it —
//! in `scripts/verify-tpm-import.sh`, which needs Docker and runs locally.

#![cfg(all(feature = "pnc-rustcrypto", feature = "std"))]

use iso15118::pnc::PncError;
use iso15118::pnc::envelope::tpm::{self, TpmInfo};
use iso15118::pnc::pki::Certificate;
use iso15118::pnc::rustcrypto::{AgreementKey, Backend, Sha2};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/pki/iso20-crypto/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("run scripts/make-test-pki.sh iso20-crypto: {path}: {e}"))
}

fn info() -> TpmInfo {
    TpmInfo {
        storage_key: fixture("tpm-storage-key.bin").try_into().unwrap(),
        policy_digest: Some(fixture("tpm-policy-digest.bin").try_into().unwrap()),
    }
}

fn sealed() -> tpm::Sealed {
    let ephemeral = AgreementKey::p521(&fixture("tpm-ephemeral-private.bin")).unwrap();
    tpm::seal(
        &fixture("tpm-contract-private.bin"),
        &fixture("tpm-contract-public.bin"),
        &info(),
        &ephemeral,
        &ephemeral.public_key(),
        &Sha2,
        &Backend,
        &Backend,
    )
    .unwrap()
}

/// \[V2G20-2518\], \[V2G20-2519\]: the wrapper — `KDFe` seed, Table 19 public
/// area and Name, `KDFa` keys, AES-256-CFB, HMAC-SHA-512 — matches the
/// independent implementation byte for byte, unpadded \[V2G20-2521\].
#[test]
fn the_wrapper_matches_the_other_implementation() {
    let sealed = sealed();
    assert_eq!(sealed.encrypted_private_key, fixture("tpm-encrypted-private-key.bin"));
    assert_eq!(sealed.encrypted_private_key.len(), 142);
}

/// \[V2G20-2523\]: the vehicle turns the message into `TPM2_Import`'s inputs;
/// the public area is Table 19's, with the OEM policy as `authPolicy`.
#[test]
fn the_vehicle_gets_tpm2_import_inputs() {
    let sealed = sealed();
    let policy: [u8; 64] = fixture("tpm-policy-digest.bin").try_into().unwrap();
    let inputs = tpm::import_inputs(
        &fixture("tpm-contract-public.bin"),
        Some(&policy),
        &sealed.encrypted_private_key,
        &sealed.dh_public_key,
    )
    .unwrap();
    assert_eq!(inputs.public, fixture("tpm-object-public.bin"));
    assert_eq!(inputs.duplicate.len(), 2 + 142);
    assert_eq!(inputs.in_sym_seed.len(), 2 + 2 * (2 + 66));
}

/// \[V2G20-2521\]: over 206 bytes, a digest that is not SHA-512, an encrypted
/// sensitive area of the wrong size, or a DH key that is not `04 ‖ X ‖ Y` is
/// refused before anything reaches the TPM.
#[test]
fn malformed_inputs_are_refused() {
    let sealed = sealed();
    let contract = fixture("tpm-contract-public.bin");
    let blob = &sealed.encrypted_private_key;
    let dh = &sealed.dh_public_key;
    let refused = |b: &[u8], d: &[u8]| {
        matches!(tpm::import_inputs(&contract, None, b, d), Err(PncError::BadEnvelope { .. }))
    };
    assert!(refused(&[0u8; 207], dh));
    let mut wrong_digest = blob.clone();
    wrong_digest[1] = 0x20;
    assert!(refused(&wrong_digest, dh));
    assert!(refused(&blob[..blob.len() - 1], dh));
    let mut compressed = dh.clone();
    compressed[0] = 0x02;
    assert!(refused(blob, &compressed));
    assert!(refused(blob, &dh[..132]));
}

/// \[V2G20-2594\]–\[V2G20-2596\], \[V2G20-2595\]: an OEM certificate with TPM
/// information selects the TPM method, and its values decode.
#[test]
fn the_certificate_selects_the_method() {
    let der = fixture("p521-tpm-oem.der");
    let cert = Certificate::parse(&der).unwrap();
    assert!(tpm::applies(&cert));
    assert_eq!(tpm::tpm_info(&cert).unwrap(), Some(info()));
    let plain = fixture("p521-plain.der");
    let plain = Certificate::parse(&plain).unwrap();
    assert!(!tpm::applies(&plain));
    assert_eq!(tpm::tpm_info(&plain).unwrap(), None);
}

/// \[V2G20-2516\]: `TPMStorageKey` is the storage key in uncompressed form,
/// X ‖ Y — 132 bytes, base64. The SA's ECDH runs against exactly that point;
/// the same key with its `04` prefix, or compressed, is not one.
#[test]
fn the_storage_key_is_the_uncompressed_point_and_nothing_else() {
    let der = fixture("p521-tpm-oem.der");
    let decoded = tpm::tpm_info(&Certificate::parse(&der).unwrap()).unwrap().unwrap();
    assert_eq!(decoded.storage_key.as_slice(), fixture("tpm-storage-key.bin"));

    let mut prefixed = vec![0x04];
    prefixed.extend(fixture("tpm-storage-key.bin"));
    let same = base64(&prefixed[1..]);
    let mut cert = Certificate::parse(&der).unwrap();
    cert.tpm_storage_key = Some(same.as_bytes());
    assert_eq!(tpm::tpm_info(&cert).unwrap(), Some(decoded));
    for wrong in [base64(&prefixed), base64(&prefixed[..67])] {
        let mut cert = Certificate::parse(&der).unwrap();
        cert.tpm_storage_key = Some(wrong.as_bytes());
        assert!(matches!(tpm::tpm_info(&cert), Err(PncError::BadEnvelope { .. })));
    }
}

/// \[V2G20-2517\]: a `TpmPolicyDigest` seals the contract key to the policy —
/// it becomes the key's `authPolicy`, bytes in the order the certificate
/// gives them — and without one the key is not sealed to any. A digest that is
/// not 64 bytes, or one without a storage key, is refused.
#[test]
fn the_policy_digest_seals_the_key_to_the_policy() {
    let sealed = sealed();
    let contract = fixture("tpm-contract-public.bin");
    let policy: [u8; 64] = fixture("tpm-policy-digest.bin").try_into().unwrap();
    let inputs = |policy: Option<&[u8; 64]>| {
        tpm::import_inputs(&contract, policy, &sealed.encrypted_private_key, &sealed.dh_public_key)
            .unwrap()
            .public
    };
    let with = inputs(Some(&policy));
    assert_eq!(with, fixture("tpm-object-public.bin"));
    assert!(with.windows(64).any(|w| w == policy));
    let without = inputs(None);
    assert!(!without.windows(64).any(|w| w == policy));

    let der = fixture("p521-tpm-oem.der");
    let short = base64(&policy[..63]);
    let mut cert = Certificate::parse(&der).unwrap();
    cert.tpm_policy_digest = Some(short.as_bytes());
    assert!(matches!(tpm::tpm_info(&cert), Err(PncError::BadEnvelope { .. })));
    let mut cert = Certificate::parse(&der).unwrap();
    cert.tpm_storage_key = None;
    assert!(matches!(tpm::tpm_info(&cert), Err(PncError::BadEnvelope { .. })));
}

/// \[V2G20-2520\]: the SA's ephemeral key travels as `DHPublicKey`, the
/// uncompressed secp521r1 point `04 ‖ X ‖ Y`, and reaches `TPM2_Import` as
/// that point's coordinates.
#[test]
fn the_ephemeral_key_is_sent_as_an_uncompressed_point() {
    let ephemeral = AgreementKey::p521(&fixture("tpm-ephemeral-private.bin")).unwrap();
    let sealed = sealed();
    assert_eq!(sealed.dh_public_key, ephemeral.public_key());
    assert_eq!((sealed.dh_public_key.len(), sealed.dh_public_key[0]), (133, 0x04));
    let inputs = tpm::import_inputs(
        &fixture("tpm-contract-public.bin"),
        None,
        &sealed.encrypted_private_key,
        &sealed.dh_public_key,
    )
    .unwrap();
    let (x, y) = sealed.dh_public_key[1..].split_at(66);
    let mut seed = vec![0x00, 0x88, 0x00, 0x42];
    seed.extend_from_slice(x);
    seed.extend_from_slice(&[0x00, 0x42]);
    seed.extend_from_slice(y);
    assert_eq!(inputs.in_sym_seed, seed);
}

/// RFC 4648 base64, padded — how the certificate carries both values.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n =
            chunk.iter().enumerate().fold(0u32, |acc, (i, &b)| acc | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 0x3F) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}
