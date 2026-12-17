//! Revocation status, as both generations make it part of path validation.
//!
//! Every OCSP response and CRL here is minted by **OpenSSL** acting as
//! responder and CA (`scripts/make-test-pki.sh revocation`), so each verdict is
//! about bytes a third implementation built from RFC 6960 and RFC 5280.
//!
//! `openssl ocsp` stamps `thisUpdate` with the time it runs, so the responses
//! carry no fixed date; `minted-at` records that instant and every test derives
//! its "now" from it. Certificates and CRLs carry absolute dates.
//!
//! Each test is named for the rule it enforces, and cites it.

#![cfg(all(feature = "pnc-rustcrypto", feature = "std", feature = "iso2", feature = "iso20"))]

use iso15118::pnc::pki::{
    self, CertId, CertIdError, Certificate, ChainError, Environment, Evidence, EvidenceError,
    HashAlgorithm, Hasher, KeyUsage, Policy, Profile, Reason, Source, Standing, TrustAnchor,
    TrustAnchors, Unknown, Validated, VerifyWith,
};
use iso15118::pnc::rustcrypto::Backend;
use iso15118::pnc::{PncError, Suite};

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/pki/revocation/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("run scripts/make-test-pki.sh revocation: {path}: {e}"))
}

fn der(name: &str) -> Vec<u8> {
    fixture(&format!("{name}.der"))
}

/// An hour after the OCSP responses were minted: inside every response's
/// window, and inside every certificate's and CRL's.
fn now() -> i64 {
    let text = String::from_utf8(fixture("minted-at")).expect("minted-at is text");
    text.trim().parse::<i64>().expect("minted-at is Unix seconds") + HOUR
}

fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

/// Validates `chain` against one anchor in `environment`, with `ocsp` and
/// `crls` as evidence, at `at`.
fn check_at(
    chain: &[&str],
    anchor: &str,
    environment: Environment,
    policy: Policy,
    ocsp: &[&str],
    crls: &[&str],
    at: i64,
) -> Result<Vec<Standing>, ChainError> {
    let chain: Vec<Vec<u8>> = chain.iter().map(|n| der(n)).collect();
    let anchor = der(anchor);
    let ocsp: Vec<Vec<u8>> = ocsp.iter().map(|n| der(n)).collect();
    let crls: Vec<Vec<u8>> = crls.iter().map(|n| der(n)).collect();
    run(&refs(&chain), &anchor, environment, policy, &refs(&ocsp), &refs(&crls), at, &Backend)
        .map(|v| v.standing)
}

#[allow(clippy::too_many_arguments)]
fn run<'a>(
    chain: &[&'a [u8]],
    anchor: &'a [u8],
    environment: Environment,
    policy: Policy,
    ocsp: &[&[u8]],
    crls: &[&[u8]],
    at: i64,
    backend: &(impl VerifyWith + Hasher),
) -> Result<Validated<'a>, ChainError> {
    let anchors = [match environment {
        Environment::Public => TrustAnchor::public(anchor, "test"),
        Environment::Private => TrustAnchor::private(anchor, "test"),
    }];
    pki::validate(
        chain,
        &TrustAnchors::new(&anchors),
        policy,
        &Evidence::new(ocsp, crls),
        at,
        backend,
    )
}

fn check(
    chain: &[&str],
    anchor: &str,
    environment: Environment,
    policy: Policy,
    ocsp: &[&str],
    crls: &[&str],
) -> Result<Vec<Standing>, ChainError> {
    check_at(chain, anchor, environment, policy, ocsp, crls, now())
}

const R2_SECC: [&str; 3] = ["r2/secc", "r2/sub2", "r2/sub1"];
const R2_CONTRACT: [&str; 3] = ["r2/contract", "r2/sub2", "r2/sub1"];
const R20_SECC: [&str; 3] = ["r20/secc", "r20/sub2", "r20/sub1"];
const PE: [&str; 2] = ["pe/leaf", "pe/sub"];

const ISO2_SECC: Policy = Policy::iso2(Profile::SeccCertificate);
const ISO20_SECC: Policy = Policy::iso20(Profile::SeccCertificate);
const ISO2_CONTRACT: Policy = Policy::iso2(Profile::ContractCertificate);

use Environment::{Private, Public};

fn rejected(index: usize, error: EvidenceError) -> ChainError {
    ChainError::EvidenceRejected { index: Some(index), error }
}

// ---------------------------------------------------------------------------
// US1 — the vehicle refuses a station chain it cannot vouch for
// ---------------------------------------------------------------------------

/// \[V2G2-070\] and its NOTE 1: under -2 the Sub-CAs need a good response, the
/// leaf none.
#[test]
fn iso2_public_needs_good_sub_cas_only() {
    let standing =
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-good", "r2/sub1-good"], &[])
            .unwrap();
    assert_eq!(standing[0], Standing::Unknown(Unknown::NoEvidence));
    assert!(standing[1].is_good() && standing[2].is_good());
    assert!(matches!(standing[1], Standing::Good { source: Source::Ocsp, .. }));
}

/// \[V2G2-873\]: a chain to a V2G root with a Sub-CA's response missing is
/// aborted.
#[test]
fn iso2_public_missing_sub_ca_status_is_refused() {
    assert_eq!(
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-good"], &[]),
        Err(ChainError::StatusMissing { index: 2 })
    );
    assert_eq!(
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &[], &[]),
        Err(ChainError::StatusMissing { index: 1 })
    );
}

/// \[V2G2-872\]/\[V2G2-873\]: a private environment staples nothing, and needs
/// nothing — the -2 chain that needs its Sub-CAs' status under a public root
/// needs none under the same root configured as private.
#[test]
fn iso2_private_needs_no_status() {
    let standing = check(&R2_SECC, "r2/root", Private, ISO2_SECC, &[], &[]).unwrap();
    assert!(standing.iter().all(|s| *s == Standing::Unknown(Unknown::NoEvidence)));
}

/// \[V2G20-1240\]/\[V2G20-2416\]: under -20 every certificate the station sent,
/// the leaf included, needs a good response.
#[test]
fn iso20_public_needs_every_certificate() {
    let all = ["r20/secc-good", "r20/sub2-good", "r20/sub1-good"];
    let standing = check(&R20_SECC, "r20/root", Public, ISO20_SECC, &all, &[]).unwrap();
    assert!(standing.iter().all(Standing::is_good));
    assert_eq!(
        check(&R20_SECC, "r20/root", Public, ISO20_SECC, &all[1..], &[]),
        Err(ChainError::StatusMissing { index: 0 })
    );
}

/// \[V2G20-2415\]: a status other than good fails the whole chain.
#[test]
fn iso20_a_revoked_leaf_fails_the_chain() {
    let evidence = ["r20/secc-revoked", "r20/sub2-good", "r20/sub1-good"];
    assert!(matches!(
        check(&R20_SECC, "r20/root", Public, ISO20_SECC, &evidence, &[]),
        Err(ChainError::Revoked { index: 0, reason: Some(Reason::KeyCompromise), .. })
    ));
}

/// \[V2G20-2410\]/\[V2G20-2417\]: a private SECC staples for none of its
/// certificates or for all of them.
#[test]
fn iso20_private_is_all_or_none() {
    assert!(check(&PE, "pe/root", Private, ISO20_SECC, &[], &[]).is_ok());
    assert_eq!(
        check(&PE, "pe/root", Private, ISO20_SECC, &["pe/leaf-good"], &[]),
        Err(ChainError::StatusMissing { index: 1 })
    );
    assert!(
        check(&PE, "pe/root", Private, ISO20_SECC, &["pe/leaf-good", "pe/sub-good"], &[]).is_ok()
    );
}

/// \[V2G2-876\]: a -2 response may be valid for four weeks and no longer.
#[test]
fn iso2_response_validity_is_at_most_four_weeks() {
    assert!(
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-28days", "r2/sub1-good"], &[])
            .is_ok()
    );
    assert!(matches!(
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-29days", "r2/sub1-good"], &[]),
        Err(ChainError::EvidenceRejected {
            index: Some(1),
            error: EvidenceError::ValidityTooLong { seconds }
        }) if seconds == 29 * DAY
    ));
}

/// \[V2G20-1021\]: a -20 response may be valid for one week and no longer.
#[test]
fn iso20_response_validity_is_at_most_one_week() {
    let evidence = ["r20/secc-8days", "r20/sub2-good", "r20/sub1-good"];
    assert!(matches!(
        check(&R20_SECC, "r20/root", Public, ISO20_SECC, &evidence, &[]),
        Err(ChainError::EvidenceRejected {
            index: Some(0),
            error: EvidenceError::ValidityTooLong { .. }
        })
    ));
}

/// RFC 6960 §3.2 (6)/(7): a response is evidence only between `thisUpdate` and
/// `nextUpdate`.
#[test]
fn a_response_outside_its_window_is_rejected() {
    let evidence = ["r2/sub2-good", "r2/sub1-good"];
    let early = now() - 2 * HOUR;
    let late = now() + 8 * DAY;
    assert_eq!(
        check_at(&R2_SECC, "r2/root", Public, ISO2_SECC, &evidence, &[], early),
        Err(rejected(1, EvidenceError::NotYetValid))
    );
    assert_eq!(
        check_at(&R2_SECC, "r2/root", Public, ISO2_SECC, &evidence, &[], late),
        Err(rejected(1, EvidenceError::Stale))
    );
}

/// RFC 6960 §4.2.2.2, \[V2G2-875\], \[V2G20-2413\]: a delegated responder needs
/// `id-kp-OCSPSigning` from the certificate's own issuer.
#[test]
fn a_responder_without_ocsp_signing_is_not_authorised() {
    assert_eq!(
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-rogue", "r2/sub1-good"], &[]),
        Err(rejected(1, EvidenceError::ResponderNotAuthorized))
    );
}

/// \[V2G20-1008\]: a response the issuing CA did not sign carries its
/// responder's certificate, and is believed only with it. `r2/sub2-good` is
/// signed by Sub-CA 1's delegated responder and carries its certificate; the
/// same response with `certs` removed — the signed part untouched — names a
/// responder nobody can check.
#[test]
fn a_delegated_response_without_its_responder_certificate_is_refused() {
    let with = der("r2/sub2-good");
    let without = without_certs(&with);
    assert!(without.len() < with.len());
    let chain: Vec<Vec<u8>> = R2_SECC.iter().map(|n| der(n)).collect();
    let (sub1, root) = (der("r2/sub1-good"), der("r2/root"));
    let at = |ocsp: &[u8]| {
        run(&refs(&chain), &root, Public, ISO2_SECC, &[ocsp, &sub1], &[], now(), &Backend)
            .map(|_| ())
    };
    assert_eq!(at(&with), Ok(()));
    assert_eq!(at(&without), Err(rejected(1, EvidenceError::ResponderIdMismatch)));
}

/// `OCSPResponse` with the `certs` field of its `BasicOCSPResponse` removed.
fn without_certs(response: &[u8]) -> Vec<u8> {
    fn tlv(der: &[u8]) -> (u8, &[u8], usize) {
        let (len, head) = if der[1] < 0x80 {
            (usize::from(der[1]), 2)
        } else {
            let n = usize::from(der[1] & 0x7F);
            (der[2..2 + n].iter().fold(0, |acc, &b| acc << 8 | usize::from(b)), 2 + n)
        };
        (der[0], &der[head..head + len], head + len)
    }
    fn encode(tag: u8, contents: &[u8]) -> Vec<u8> {
        let len = u16::try_from(contents.len()).expect("a response under 64 KiB");
        let [high, low] = len.to_be_bytes();
        let mut out = vec![tag];
        match len {
            0..0x80 => out.push(low),
            0x80..=0xFF => out.extend([0x81, low]),
            _ => out.extend([0x82, high, low]),
        }
        out.extend_from_slice(contents);
        out
    }
    let (_, outer, _) = tlv(response);
    let (_, _, status_len) = tlv(outer);
    let (_, explicit, _) = tlv(&outer[status_len..]);
    let (_, bytes, _) = tlv(explicit);
    let (_, _, oid_len) = tlv(bytes);
    let (_, octets, _) = tlv(&bytes[oid_len..]);
    let (_, basic, _) = tlv(octets);
    let mut kept = Vec::new();
    let mut rest = basic;
    while !rest.is_empty() {
        let (tag, _, len) = tlv(rest);
        if tag != 0xA0 {
            kept.extend_from_slice(&rest[..len]);
        }
        rest = &rest[len..];
    }
    let basic = encode(0x30, &kept);
    let mut bytes_seq = bytes[..oid_len].to_vec();
    bytes_seq.extend(encode(0x04, &basic));
    let mut outer_seq = outer[..status_len].to_vec();
    outer_seq.extend(encode(0xA0, &encode(0x30, &bytes_seq)));
    encode(0x30, &outer_seq)
}

/// \[V2G2-649\]: a stapled response lasts a week — the fixtures' `nextUpdate`
/// is seven days after `thisUpdate` — so the station refreshes it at least that
/// often, with the request built here, byte for byte OpenSSL's.
#[test]
fn a_stapled_response_is_refreshed_within_a_week() {
    let evidence = ["r2/sub2-good", "r2/sub1-good"];
    let minted = now() - HOUR;
    assert!(
        check_at(&R2_SECC, "r2/root", Public, ISO2_SECC, &evidence, &[], minted + 6 * DAY).is_ok()
    );
    assert_eq!(
        check_at(&R2_SECC, "r2/root", Public, ISO2_SECC, &evidence, &[], minted + 7 * DAY + HOUR),
        Err(rejected(1, EvidenceError::Stale))
    );
    let (sub2, sub1) = (der("r2/sub2"), der("r2/sub1"));
    let (sub2, sub1) = (Certificate::parse(&sub2).unwrap(), Certificate::parse(&sub1).unwrap());
    let refresh = CertId::of(&sub2, &sub1, HashAlgorithm::Sha1, &Backend).unwrap().to_request();
    assert_eq!(refresh, der("r2/request-sub2-sha1"));
}

/// \[V2G20-2414\]: a response whose signature does not verify fails the chain.
#[test]
fn a_bad_response_signature_is_rejected() {
    let chain: Vec<Vec<u8>> = R2_SECC.iter().map(|n| der(n)).collect();
    let mut forged = der("r2/sub1-good");
    // Issued without `certs`, so the last octet is the signature's `s`; its low
    // bit changes the number and nothing about the encoding.
    *forged.last_mut().unwrap() ^= 0x01;
    let good = der("r2/sub2-good");
    let root = der("r2/root");
    assert_eq!(
        run(&refs(&chain), &root, Public, ISO2_SECC, &[&good, &forged], &[], now(), &Backend)
            .map(|_| ()),
        Err(rejected(2, EvidenceError::BadSignature))
    );
}

/// \[V2G20-2415\]: a responder that does not know the certificate has not said
/// it is good.
#[test]
fn an_unknown_status_is_rejected() {
    assert_eq!(
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-unknown", "r2/sub1-good"], &[]),
        Err(rejected(1, EvidenceError::StatusUnknown))
    );
}

/// A revoked Sub-CA is every station beneath it.
#[test]
fn a_revoked_sub_ca_fails_the_chain() {
    assert!(matches!(
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-revoked", "r2/sub1-good"], &[]),
        Err(ChainError::Revoked { index: 1, reason: Some(Reason::KeyCompromise), .. })
    ));
}

/// RFC 6960 §4.1.1: a `CertID` may be hashed with SHA-256 and a `ResponderID`
/// may name the key rather than the subject.
#[test]
fn sha256_cert_ids_and_responder_ids_by_key_match() {
    assert!(
        check(
            &R2_SECC,
            "r2/root",
            Public,
            ISO2_SECC,
            &["r2/sub2-good-sha256-bykey", "r2/sub1-good"],
            &[]
        )
        .is_ok()
    );
}

/// A backend that cannot compute a `CertID`'s hash leaves the response
/// unreadable — never good.
#[test]
fn a_cert_id_the_backend_cannot_hash_is_rejected() {
    struct NoSha1;
    impl VerifyWith for NoSha1 {
        fn verify_with(
            &self,
            suite: Suite,
            key: &[u8],
            data: &[u8],
            sig: &[u8],
        ) -> Result<(), PncError> {
            Backend.verify_with(suite, key, data, sig)
        }
    }
    impl Hasher for NoSha1 {
        fn hash(&self, alg: HashAlgorithm, data: &[u8]) -> Option<Vec<u8>> {
            (alg != HashAlgorithm::Sha1).then(|| Backend.hash(alg, data)).flatten()
        }
    }
    let chain: Vec<Vec<u8>> = R2_SECC.iter().map(|n| der(n)).collect();
    let (sub2, sub1, root) = (der("r2/sub2-good"), der("r2/sub1-good"), der("r2/root"));
    let result = run(&refs(&chain), &root, Public, ISO2_SECC, &[&sub2, &sub1], &[], now(), &NoSha1);
    assert!(matches!(
        result,
        Err(ChainError::EvidenceRejected { error: EvidenceError::UnsupportedHash, .. })
    ));
}

/// Evidence that cannot be read cannot be attributed to a certificate, and is
/// refused rather than ignored.
#[test]
fn unreadable_evidence_is_refused() {
    let chain: Vec<Vec<u8>> = R2_SECC.iter().map(|n| der(n)).collect();
    let root = der("r2/root");
    assert_eq!(
        run(&refs(&chain), &root, Public, ISO2_SECC, &[b"\x30\x03\x0a\x01"], &[], now(), &Backend)
            .map(|_| ()),
        Err(ChainError::EvidenceRejected { index: None, error: EvidenceError::Malformed })
    );
    let many: Vec<&[u8]> = vec![b"".as_slice(); pki::MAX_EVIDENCE + 1];
    assert_eq!(
        run(&refs(&chain), &root, Public, ISO2_SECC, &many, &[], now(), &Backend).map(|_| ()),
        Err(ChainError::EvidenceRejected { index: None, error: EvidenceError::TooLarge })
    );
}

// ---------------------------------------------------------------------------
// US2 — the station knows whether a contract was withdrawn
// ---------------------------------------------------------------------------

/// \[V2G2-693\], \[V2G2-695\], \[V2G20-2214\]: a CRL listing the contract
/// certificate refuses it, with the code each generation prescribes —
/// `FAILED_CertificateRevoked` under -2, in `AuthorizationRes` and
/// `CertificateUpdateRes` alike.
#[test]
fn a_crl_listing_the_contract_leaf_refuses_it() {
    let error =
        check(&R2_CONTRACT, "r2/root", Public, ISO2_CONTRACT, &[], &["r2/crl-sub2-contract"])
            .unwrap_err();
    assert!(matches!(
        error,
        ChainError::Revoked { index: 0, reason: Some(Reason::KeyCompromise), .. }
    ));
    assert_eq!(
        iso15118::pnc::iso2::response_code(&error),
        iso15118::iso2::ResponseCode::FAILEDCertificateRevoked
    );
    assert_eq!(
        iso15118::pnc::iso20::response_code(&error),
        iso15118::iso20::common::ResponseCode::WARNINGCertificateRevoked
    );
}

/// \[V2G20-1412\]: a certificate in the chain shown revoked — by an OCSP
/// response or by a CRL, a Sub-CA as much as the leaf — answers
/// `WARNING_CertificateRevoked`.
#[test]
fn a_revoked_certificate_anywhere_in_the_chain_answers_certificate_revoked() {
    use iso15118::iso20::common::ResponseCode;
    let by_ocsp =
        check(&R2_SECC, "r2/root", Public, ISO2_SECC, &["r2/sub2-revoked", "r2/sub1-good"], &[])
            .unwrap_err();
    let by_crl = check(&R2_CONTRACT, "r2/root", Public, ISO2_CONTRACT, &[], &["r2/crl-sub1-sub2"])
        .unwrap_err();
    for error in [by_ocsp, by_crl] {
        assert!(matches!(error, ChainError::Revoked { index: 1, .. }), "{error:?}");
        assert_eq!(
            iso15118::pnc::iso20::response_code(&error),
            ResponseCode::WARNINGCertificateRevoked
        );
    }
    assert_ne!(
        iso15118::pnc::iso20::response_code(&ChainError::NoTrustAnchor),
        ResponseCode::WARNINGCertificateRevoked
    );
}

/// \[V2G2-822\]: under -2 the contract key is the static half of
/// `CertificateUpdate`'s ECDH \[V2G2-821\], so a contract certificate without
/// `keyAgreement` is refused; the same leaf is a contract certificate under
/// -20's rules, where \[V2G20-822\] names only the OEM provisioning one.
#[test]
fn an_iso2_contract_certificate_needs_key_agreement() {
    let without = ["r2/contract-sign", "r2/sub2", "r2/sub1"];
    let usage = Certificate::parse(&der(without[0])).unwrap().key_usage.unwrap();
    assert!(!usage.contains(KeyUsage::KEY_AGREEMENT));
    assert_eq!(
        check(&without, "r2/root", Private, ISO2_CONTRACT, &[], &[]),
        Err(ChainError::Profile { wanted: "the KeyUsage bits its profile requires" })
    );
    assert!(check(&R2_CONTRACT, "r2/root", Private, ISO2_CONTRACT, &[], &[]).is_ok());
    let leaf = der(without[0]);
    let (sub2, sub1, root) = (der("r2/sub2"), der("r2/sub1"), der("r2/root"));
    let iso20 = Policy::iso20(Profile::ContractCertificate);
    assert_eq!(
        run(&[&leaf, &sub2, &sub1], &root, Private, iso20, &[], &[], now(), &Backend).map(|_| ()),
        Err(ChainError::AlgorithmNotAllowed { index: 0 }),
        "the leaf profile is checked first: reaching -20's algorithm rule means its key usage passed"
    );
}

/// A withdrawn Sub-CA is every contract beneath it.
#[test]
fn a_crl_listing_a_sub_ca_refuses_the_chain() {
    assert!(matches!(
        check(&R2_CONTRACT, "r2/root", Public, ISO2_CONTRACT, &[], &["r2/crl-sub1-sub2"]),
        Err(ChainError::Revoked { index: 1, reason: Some(Reason::CaCompromise), .. })
    ));
}

/// A current CRL that does not list the certificate is good evidence for it.
#[test]
fn an_empty_crl_vouches_for_the_contract() {
    let standing =
        check(&R2_CONTRACT, "r2/root", Public, ISO2_CONTRACT, &[], &["r2/crl-sub2-empty"]).unwrap();
    assert!(matches!(standing[0], Standing::Good { source: Source::Crl, .. }));
    assert_eq!(standing[1], Standing::Unknown(Unknown::NoEvidence));
}

/// RFC 5280 §5.1.2.5 and §5.2.3: a stale CRL, or one without `CRLNumber`, is
/// not evidence — and evidence handed in that fails refuses.
#[test]
fn a_stale_or_unnumbered_crl_is_rejected() {
    assert_eq!(
        check(&R2_CONTRACT, "r2/root", Public, ISO2_CONTRACT, &[], &["r2/crl-sub2-stale"]),
        Err(rejected(0, EvidenceError::Stale))
    );
    assert_eq!(
        check(&R2_CONTRACT, "r2/root", Public, ISO2_CONTRACT, &[], &["r2/crl-sub2-unnumbered"]),
        Err(rejected(0, EvidenceError::MissingCrlNumber))
    );
}

/// \[V2G20-2214\] leaves fetching to the station: no evidence accepts a
/// contract chain, and says so.
#[test]
fn no_evidence_accepts_a_contract_chain_and_says_so() {
    let standing = check(&R2_CONTRACT, "r2/root", Public, ISO2_CONTRACT, &[], &[]).unwrap();
    assert!(standing.iter().all(|s| *s == Standing::Unknown(Unknown::NoEvidence)));
    assert_eq!(standing.len(), 3);
}

/// A revocation is never outvoted: a good OCSP response does not cancel a CRL
/// listing.
#[test]
fn revoked_beats_good() {
    assert!(matches!(
        check(
            &R2_CONTRACT,
            "r2/root",
            Public,
            ISO2_CONTRACT,
            &["r2/sub2-good"],
            &["r2/crl-sub1-sub2"]
        ),
        Err(ChainError::Revoked { index: 1, .. })
    ));
}

/// \[V2G2-470\], \[V2G2-474\], \[V2G2-824\]; \[V2G20-2212\], \[V2G20-2213\],
/// \[V2G20-2215\]: the codes for the other refusals.
#[test]
fn response_codes_for_both_generations() {
    use iso15118::iso2::ResponseCode as R2;
    use iso15118::iso20::common::ResponseCode as R20;
    use iso15118::pnc::{iso2, iso20};
    let expired = ChainError::Expired { index: 0 };
    let early = ChainError::NotYetValid { index: 0 };
    let other = ChainError::NoTrustAnchor;
    assert_eq!(iso2::response_code(&expired), R2::FAILEDCertificateExpired);
    assert_eq!(iso2::response_code(&early), R2::FAILEDCertificateExpired);
    assert_eq!(iso2::response_code(&other), R2::FAILEDCertChainError);
    assert_eq!(iso20::response_code(&expired), R20::WARNINGCertificateExpired);
    assert_eq!(iso20::response_code(&early), R20::WARNINGCertificateNotYetValid);
    assert_eq!(iso20::response_code(&other), R20::WARNINGCertificateValidationError);
}

/// The path ends where the anchor is reached: `Validated` reports exactly the
/// certificates it walked, and one standing for each.
#[test]
fn the_path_reported_is_the_path_walked() {
    let chain: Vec<Vec<u8>> = R2_CONTRACT.iter().map(|n| der(n)).collect();
    let root = der("r2/root");
    let v = run(&refs(&chain), &root, Public, ISO2_CONTRACT, &[], &[], now(), &Backend).unwrap();
    assert_eq!(v.intermediates.len(), 2);
    assert_eq!(v.standing.len(), 3);
    assert_eq!(v.environment, Public);
}

// --- OCSP requests: what the caller sends, byte for byte what OpenSSL sends --

/// Issuer, certificate, hash, and the request `openssl ocsp -reqout` wrote.
const REQUESTS: [(&str, &str, HashAlgorithm, &str); 4] = [
    ("r2/sub1", "r2/sub2", HashAlgorithm::Sha1, "r2/request-sub2-sha1"),
    ("r2/sub1", "r2/sub2", HashAlgorithm::Sha256, "r2/request-sub2-sha256"),
    ("r20/sub2", "r20/secc", HashAlgorithm::Sha384, "r20/request-secc-sha384"),
    ("r20/sub2", "r20/secc", HashAlgorithm::Sha512, "r20/request-secc-sha512"),
];

/// RFC 6960 §4.1.1: a request built from the certificates is OpenSSL's,
/// for every hash a `CertID` may use.
#[test]
fn a_request_from_the_certificates_is_openssls() {
    for (issuer, cert, hash, openssl) in REQUESTS {
        let (issuer, cert) = (der(issuer), der(cert));
        let (issuer, cert) =
            (Certificate::parse(&issuer).unwrap(), Certificate::parse(&cert).unwrap());
        let id = CertId::of(&cert, &issuer, hash, &Backend).unwrap();
        assert_eq!(id.to_request(), der(openssl), "{openssl}");
    }
}

/// The same request from the four values OCPP's `OCSPRequestData` carries,
/// the serial as the unsigned number OCPP's hex denotes.
#[test]
fn a_request_from_ocpps_hash_data_is_openssls() {
    for (issuer, cert, hash, openssl) in REQUESTS {
        let (issuer, cert) = (der(issuer), der(cert));
        let (issuer, cert) =
            (Certificate::parse(&issuer).unwrap(), Certificate::parse(&cert).unwrap());
        let of = CertId::of(&cert, &issuer, hash, &Backend).unwrap();
        let id =
            CertId::new(hash, of.issuer_name_hash(), of.issuer_key_hash(), of.serial()).unwrap();
        assert_eq!(id, of);
        assert_eq!(id.to_request(), der(openssl), "{openssl}");
    }
}

/// A serial whose top bit is set needs a sign octet to stay positive; one
/// with leading zeros has them dropped. OpenSSL's `-serial 0x80` is the check.
#[test]
fn a_serial_is_written_as_the_positive_integer_it_denotes() {
    let sub1 = der("r2/sub1");
    let sub1 = Certificate::parse(&sub1).unwrap();
    let name = Backend.hash(HashAlgorithm::Sha256, sub1.subject.encoded).unwrap();
    let key = Backend.hash(HashAlgorithm::Sha256, sub1.public_key).unwrap();
    let expected = der("r2/request-serial80-sha256");
    for serial in [&[0x80][..], &[0x00, 0x80], &[0x00, 0x00, 0x80]] {
        let id = CertId::new(HashAlgorithm::Sha256, &name, &key, serial).unwrap();
        assert_eq!(id.serial(), [0x00, 0x80]);
        assert_eq!(id.to_request(), expected);
    }
}

/// RFC 5280 §4.1.2.2: a serial is positive and at most 20 octets; a hash is
/// its algorithm's length.
#[test]
fn a_cert_id_with_impossible_values_is_refused() {
    let h = [0u8; 32];
    let sha256 = HashAlgorithm::Sha256;
    assert_eq!(
        CertId::new(sha256, &h[..20], &h, &[1]),
        Err(CertIdError::HashLength { expected: 32, found: 20 })
    );
    assert_eq!(
        CertId::new(sha256, &h, &[0; 48], &[1]),
        Err(CertIdError::HashLength { expected: 32, found: 48 })
    );
    assert_eq!(CertId::new(sha256, &h, &h, &[]), Err(CertIdError::Serial));
    assert_eq!(CertId::new(sha256, &h, &h, &[0, 0]), Err(CertIdError::Serial));
    assert_eq!(CertId::new(sha256, &h, &h, &[1; 21]), Err(CertIdError::Serial));
    // Twenty octets with the top bit set: twenty-one with the sign octet.
    let longest = CertId::new(HashAlgorithm::Sha512, &[0; 64], &[0; 64], &[0xFF; 20]).unwrap();
    assert_eq!(longest.serial().len(), 21);
    assert!(longest.to_request().len() < 200);
}

/// A `CertID` names the issuer it was hashed from, so building one for the
/// wrong issuer is refused rather than sent to a responder that answers
/// "unknown".
#[test]
fn a_cert_id_for_the_wrong_issuer_is_refused() {
    let (sub2, root) = (der("r2/sub2"), der("r2/root"));
    let (sub2, root) = (Certificate::parse(&sub2).unwrap(), Certificate::parse(&root).unwrap());
    assert_eq!(
        CertId::of(&sub2, &root, HashAlgorithm::Sha256, &Backend),
        Err(CertIdError::NotIssuer)
    );
}

#[test]
fn a_cert_id_the_backend_cannot_hash_is_refused() {
    struct OnlySha256;
    impl Hasher for OnlySha256 {
        fn hash(&self, alg: HashAlgorithm, data: &[u8]) -> Option<Vec<u8>> {
            (alg == HashAlgorithm::Sha256).then(|| Backend.hash(alg, data)).flatten()
        }
    }
    let (sub2, sub1) = (der("r2/sub2"), der("r2/sub1"));
    let (sub2, sub1) = (Certificate::parse(&sub2).unwrap(), Certificate::parse(&sub1).unwrap());
    assert!(CertId::of(&sub2, &sub1, HashAlgorithm::Sha256, &OnlySha256).is_ok());
    assert_eq!(
        CertId::of(&sub2, &sub1, HashAlgorithm::Sha1, &OnlySha256),
        Err(CertIdError::UnsupportedHash)
    );
}
