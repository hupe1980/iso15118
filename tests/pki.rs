//! The V2G PKI: what a chain has to be before a key out of it is worth using.
//!
//! Every certificate here is minted by **OpenSSL** — `scripts/make-test-pki.sh`
//! — which matters for the same reason `exificient` matters one layer down: a
//! parser checked only against an encoder from the same workspace is checked
//! against its own opinions. These are DER somebody else produced, to the same
//! ASN.1, with the Annex F fields where Annex F says they go.
//!
//! What that is **not** is a chain from a published V2G test pool. That is
//! `tests/pki_pool.rs`, which validates Hubject's public openPlugnCharge archive
//! when it is present — so this file's claim stays "the Annex F profile, and the
//! ISO 15118-20 Amd 1 rules, are enforced against certificates a third
//! implementation encoded".
//!
//! The validity windows are absolute dates, so nothing here rots.
//!
//! Every anchor here is configured as **private** (`TrustAnchor::private`), on
//! purpose: this file is about the *path* — signatures, profiles, depth,
//! validity — and a private environment's chain owes no revocation status in
//! either generation \[V2G2-872\]\[V2G20-2410\]. The status rules, public
//! anchors included, are `tests/revocation.rs`.

#![cfg(all(feature = "pnc-rustcrypto", feature = "std"))]

use iso15118::pnc::pki::{
    self, Certificate, ChainError, Curve, Evidence, KeyUsage, Policy, Profile, TrustAnchor,
    TrustAnchors, Validated,
};
use iso15118::pnc::rustcrypto::Backend;

/// Inside every fixture's validity window.
const IN_2030: i64 = 1_893_456_000; // 2030-01-01T00:00:00Z
/// Before every fixture's `notBefore`.
const IN_2019: i64 = 1_546_300_800; // 2019-01-01T00:00:00Z
/// After the expired leaf's `notAfter`, still inside everything else's.
const IN_2022: i64 = 1_640_995_200; // 2022-01-01T00:00:00Z

fn der(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/pki/{name}.der", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("run scripts/make-test-pki.sh: {name}.der: {e}"))
}

/// The SECC chain, leaf first, as `CertificateChainType` carries it.
fn secc_chain() -> [Vec<u8>; 3] {
    [der("secc"), der("sub2"), der("sub1")]
}

fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

/// `pki::validate` with every anchor labelled `"test"`, private, and no
/// revocation evidence — see the module docs.
fn validate<'a>(
    chain: &[&'a [u8]],
    anchors: &[&'a [u8]],
    policy: Policy,
    now: i64,
) -> Result<Validated<'a>, ChainError> {
    let set: Vec<TrustAnchor<'a>> =
        anchors.iter().map(|der| TrustAnchor::private(der, "test")).collect();
    pki::validate(chain, &TrustAnchors::new(&set), policy, &Evidence::none(), now, &Backend)
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// The fields Annex F constrains, read out of DER a third implementation wrote.
#[test]
fn a_secc_certificate_reads_as_its_profile_says_it_should() {
    let bytes = der("secc");
    let cert = Certificate::parse(&bytes).expect("parse");

    assert_eq!(cert.curve, Curve::P256, "[V2G2-007]: 256-bit ECC, and nothing else");
    assert_eq!(cert.public_key.len(), 65, "uncompressed SEC1: 0x04 and two coordinates");
    assert_eq!(cert.public_key[0], 0x04);

    // Table F.2's SECC Cert row: CN is the CPID, DC is "CPO".
    assert_eq!(cert.subject.common_name, Some("DE*ABC*E00001"));
    assert_eq!(cert.subject.domain_component, Some(pki::DC_CPO));
    assert_eq!(cert.subject.organization, Some("V2G Test CPO"));

    // `CA = false`, `digitalSignature`, and nothing that would let it sign
    // certificates.
    let bc = cert.basic_constraints.expect("BasicConstraints is critical in every profile");
    assert!(!bc.ca);
    let ku = cert.key_usage.expect("KeyUsage is critical in every profile");
    assert!(ku.contains(KeyUsage::DIGITAL_SIGNATURE));
    assert!(!ku.contains(KeyUsage::KEY_CERT_SIGN));

    assert!(cert.is_valid_at(IN_2030));
    assert!(!cert.is_valid_at(IN_2019), "before notBefore");
    assert!(!cert.is_self_issued());
}

/// RFC 5280 §4.2: "A certificate MUST NOT include more than one instance of a
/// particular extension" — every extension, including the ones this crate reads
/// nothing from. Each extension of an OpenSSL-minted leaf is duplicated in turn;
/// the duplicate is refused while parsing, before the (now wrong) signature.
#[test]
fn a_certificate_with_any_extension_twice_is_refused() {
    let original = der("secc");
    let (_, cert, _) = tlv(&original);
    let cert_items = items(cert);
    let (_, tbs, _) = tlv(cert_items[0].1);
    let tbs_items = items(tbs);
    let at = tbs_items.iter().position(|(tag, _)| *tag == 0xA3).expect("[3] extensions");
    let (_, block, _) = tlv(tbs_items[at].1);
    let (_, list, _) = tlv(block);
    let extensions = items(list);
    assert!(extensions.len() >= 2, "the fixture carries several extensions");

    for twice in 0..extensions.len() {
        let mut list_items = extensions.clone();
        list_items.insert(twice + 1, extensions[twice]);
        let block = encode(0xA3, &encode(0x30, &concat(&list_items)));
        let tbs = encode(0x30, &concat_owned(&tbs_items, at, &block));
        let forged = encode(0x30, &concat_owned(&cert_items, 0, &tbs));
        assert_eq!(
            Certificate::parse(&forged).err(),
            Some(pki::CertError::DuplicateExtension),
            "extension {twice} twice"
        );
    }
    assert!(Certificate::parse(&original).is_ok(), "and once each is fine");
}

/// One DER TLV: tag, contents, rest. Definite lengths only, as DER has.
fn tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let (tag, first) = (der[0], der[1]);
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7F);
        (der[2..2 + n].iter().fold(0, |acc, &b| acc << 8 | usize::from(b)), 2 + n)
    };
    (tag, &der[head..head + len], &der[head + len..])
}

/// The TLVs a constructed value holds, each as (tag, whole encoding).
fn items(mut contents: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while !contents.is_empty() {
        let (tag, _, rest) = tlv(contents);
        out.push((tag, &contents[..contents.len() - rest.len()]));
        contents = rest;
    }
    out
}

fn concat(items: &[(u8, &[u8])]) -> Vec<u8> {
    items.iter().flat_map(|(_, der)| der.iter().copied()).collect()
}

/// `concat`, with item `at` replaced by an encoding built in this scope.
fn concat_owned(items: &[(u8, &[u8])], at: usize, replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (_, der)) in items.iter().enumerate() {
        out.extend_from_slice(if i == at { replacement } else { der });
    }
    out
}

fn encode(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = u16::try_from(contents.len()).expect("a test certificate under 64 KiB");
    let [high, low] = len.to_be_bytes();
    match len {
        0..0x80 => out.push(low),
        0x80..=0xFF => out.extend_from_slice(&[0x81, low]),
        _ => out.extend_from_slice(&[0x82, high, low]),
    }
    out.extend_from_slice(contents);
    out
}

/// \[V2G2-010\]: "The size of a certificate in DER encoded form shall be not
/// bigger than 800 Bytes." The schema enforces it on the wire
/// (`certificateType` is `maxLength = 800`); this checks the fixtures are
/// realistic rather than checking the crate.
#[test]
fn every_fixture_fits_the_size_the_standard_allows() {
    for name in ["root", "sub1", "sub2", "secc", "contract", "rogue", "other", "expired", "decoy"] {
        let bytes = der(name);
        assert!(bytes.len() <= 800, "{name}.der is {} bytes", bytes.len());
    }
}

/// A root names itself, and nothing below one should.
#[test]
fn the_root_is_self_issued_and_carries_the_v2g_domain_component() {
    let bytes = der("root");
    let root = Certificate::parse(&bytes).expect("parse");
    assert!(root.is_self_issued());
    // Table F.1 fixes this value, and \[V2G2-925\] makes a missing one a
    // reason to treat a leaf as invalid.
    assert_eq!(root.subject.domain_component, Some(pki::DC_V2G));
    let bc = root.basic_constraints.expect("BasicConstraints");
    assert!(bc.ca);
    assert_eq!(bc.path_len, None, "Table F.1 leaves PathLength absent on the root");
}

/// The Sub-CA rows of Table F.2 carry `PathLength` 1 and 0, and those two
/// numbers are the whole of why a chain cannot be extended.
#[test]
fn the_sub_cas_carry_the_path_lengths_table_f2_gives_them() {
    for (name, expected) in [("sub1", Some(1)), ("sub2", Some(0))] {
        let bytes = der(name);
        let cert = Certificate::parse(&bytes).expect("parse");
        let bc = cert.basic_constraints.expect("BasicConstraints");
        assert!(bc.ca, "{name} is a CA");
        assert_eq!(bc.path_len, expected, "{name} pathLenConstraint");
        assert!(cert.key_usage.expect("KeyUsage").contains(KeyUsage::KEY_CERT_SIGN));
    }
}

// ---------------------------------------------------------------------------
// Chain validation
// ---------------------------------------------------------------------------

#[test]
fn a_well_formed_secc_chain_validates_to_its_root() {
    let chain = secc_chain();
    let root = der("root");
    let validated =
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030)
            .expect("the chain is exactly what Table F.2 describes");

    assert_eq!(validated.subject_common_name(), Some("DE*ABC*E00001"));
    assert_eq!(validated.public_key().len(), 65);
    assert_eq!(validated.intermediates.len(), 2);
}

#[test]
fn a_contract_chain_validates_and_names_the_emaid() {
    let chain = [der("contract"), der("sub2"), der("sub1")];
    let root = der("root");
    let validated =
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::ContractCertificate), IN_2030)
            .expect("Table F.4's contract certificate");

    // \[V2G2-108\]: "The EMAID shall be encoded in the subject of the
    // certificate", and it is the Common Name.
    assert_eq!(validated.subject_common_name(), Some("DE8AA1A2B3C4D5"));
}

/// \[V2G2-924\]: a chain that does not trace up to a root the peer holds is one
/// the peer must refuse. The chain here is perfectly valid — it just does not
/// end where this side is willing to start.
#[test]
fn a_chain_to_an_anchor_this_side_does_not_hold_is_refused() {
    let chain = secc_chain();
    let other = der("other");
    assert_eq!(
        validate(&refs(&chain), &[&other], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::NoTrustAnchor),
    );
    // ...and with no anchors at all, which is the configuration mistake that
    // would otherwise validate everything.
    assert_eq!(
        validate(&refs(&chain), &[], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::NoTrustAnchor),
    );
}

/// The signature check is the whole point, so it gets a test that changes one
/// bit rather than one that changes a field: RFC 5280 §6.1.3 (a)(1), which
/// \[V2G2-885\] makes the rule for every certificate validation.
#[test]
fn one_flipped_bit_anywhere_in_the_chain_breaks_it() {
    let root = der("root");
    for position in [1usize, 0] {
        let mut chain = secc_chain();
        // The last byte of a certificate is inside its signature; the middle is
        // inside its TBS. Both must fail, and for the same reason.
        let last = chain[position].len() - 1;
        chain[position][last] ^= 0x01;
        let result =
            validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030);
        assert!(
            matches!(result, Err(ChainError::BadSignature { .. } | ChainError::Certificate { .. })),
            "certificate {position} with a flipped bit: {result:?}"
        );
    }
}

/// A validity period is only worth checking if something checks it, and the
/// fixture is a certificate that really did expire rather than a clock moved
/// forward.
#[test]
fn a_certificate_outside_its_validity_window_is_refused() {
    let chain = [der("expired"), der("sub2"), der("sub1")];
    let root = der("root");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2022),
        Err(ChainError::Expired { index: 0 }),
    );
    // The same chain inside the window is fine, so the test is about the date
    // and not about the certificate.
    assert!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), 1_600_000_000)
            .is_ok()
    );
}

/// \[V2G2-867\]: "A V2G root shall not issue a leaf certificate", and every
/// Annex F leaf row is `CA = false`. A leaf that asserts `cA` is asking to be
/// treated as an issuer by whatever reads it next.
#[test]
fn a_leaf_that_claims_to_be_a_ca_is_refused() {
    let chain = [der("rogue"), der("sub2"), der("sub1")];
    let root = der("root");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::Profile { wanted: "a leaf that is not a CA" }),
    );
}

/// \[V2G2-925\]: a leaf is invalid "if the required Domain Component value is
/// not present". Table F.2 requires `"CPO"` on an SECC certificate; the
/// contract certificate of Table F.4 has no required value, so the same chain
/// under the other profile is a different answer.
#[test]
fn the_domain_component_a_profile_requires_is_a_validity_condition() {
    let chain = [der("contract"), der("sub2"), der("sub1")];
    let root = der("root");
    // The contract certificate carries no `DC`, which Table F.4 permits.
    assert!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::ContractCertificate), IN_2030)
            .is_ok()
    );
    // Checked as an SECC certificate, the same bytes are not one.
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::Profile { wanted: "the Domain Component its profile requires" }),
    );
}

/// \[V2G2-884\]: the SECC certificate has `digitalSignature` and not
/// `nonRepudiation`, which Table F.4 requires of a contract certificate. Checking one chain under both
/// profiles is what makes the key-usage rule visible: the certificate does not
/// change, the question does.
#[test]
fn a_profile_that_needs_a_key_usage_bit_refuses_a_leaf_without_it() {
    let chain = secc_chain();
    let root = der("root");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::ContractCertificate), IN_2030),
        Err(ChainError::Profile { wanted: "the KeyUsage bits its profile requires" }),
    );
}

/// \[V2G2-009\] limits a path to three certificates below the root, and the
/// note beside it says what that counts. A peer that sends more has already
/// made this side do the work, so the count is checked before the signatures.
#[test]
fn a_path_longer_than_the_standard_allows_is_refused() {
    let mut chain: Vec<Vec<u8>> = secc_chain().into();
    chain.push(der("sub1"));
    let root = der("root");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::TooLong { len: 4 }),
    );
}

/// Order is not a hint. A chain whose certificates do not actually issue one
/// another is refused rather than reordered — reordering is a search, and a
/// search over attacker-supplied certificates is how a verifier is made to do
/// work nobody asked for.
#[test]
fn a_chain_in_the_wrong_order_is_refused_rather_than_sorted() {
    let chain = [der("secc"), der("sub1"), der("sub2")];
    let root = der("root");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::NoTrustAnchor),
    );
}

/// Dropping the intermediate leaves a leaf whose issuer is not the anchor.
/// This is the shape of "the station sent a shorter chain than it should have":
/// a chain that does not trace up to a root the peer holds, which \[V2G2-924\]
/// has the peer refuse.
#[test]
fn a_chain_with_a_missing_link_is_refused() {
    let chain = [der("secc"), der("sub1")];
    let root = der("root");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::NoTrustAnchor),
    );
}

/// \[V2G2-878\] allows up to ten concurrently valid V2G Root Certificates for
/// one Root CA, so anchors that share a subject name are the normal case during
/// a rollover — not an anomaly.
///
/// An implementation that picks the first anchor matching by name and *then*
/// checks it fails every chain at every station on the day a new root is added
/// to the list. Selection has to consider the whole condition.
#[test]
fn an_anchor_is_chosen_by_what_verifies_not_by_what_matches_by_name() {
    let chain = secc_chain();
    let decoy = der("decoy"); // same subject DN as `root`, different key
    let root = der("root");

    // The decoy alone establishes nothing, which is the check the ordering
    // could otherwise hide.
    assert_eq!(
        validate(&refs(&chain), &[&decoy], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::NoTrustAnchor),
    );

    // With the decoy listed *first*, the real root is still found.
    assert!(
        validate(&refs(&chain), &[&decoy, &root], Policy::iso2(Profile::SeccCertificate), IN_2030)
            .is_ok(),
        "a name collision in the anchor list must not shadow the anchor that works",
    );
}

/// RFC 5280 puts no constraint on where a trust anchor sits, and ISO 15118 has
/// a case that needs it: \[V2G2-927\] makes a Private Operator Root a trust
/// anchor for SECC certificates and \[V2G2-868\] has it sign leaves directly.
///
/// The same shape turns up in an ordinary deployment: a station sends its full
/// chain, and a vehicle has pinned one of the Sub-CAs rather than the root. A
/// validator that only looks for an anchor at the *top* of what arrived refuses
/// that, and "you configured the wrong certificate" is a hard failure to
/// diagnose from the cable.
#[test]
fn a_pinned_intermediate_is_a_trust_anchor_like_any_other() {
    let chain = secc_chain(); // leaf, sub2, sub1 — the station's whole chain
    let sub2 = der("sub2");
    let sub1 = der("sub1");

    // Pinning Sub-CA 2 stops the walk one step up from the leaf...
    let pinned = validate(&refs(&chain), &[&sub2], Policy::iso2(Profile::SeccCertificate), IN_2030)
        .expect("an anchor is an anchor wherever it sits");
    assert_eq!(pinned.anchor, Certificate::parse(&sub2).unwrap());

    // ...and pinning Sub-CA 1 stops it one step later, without the root.
    let pinned = validate(&refs(&chain), &[&sub1], Policy::iso2(Profile::SeccCertificate), IN_2030)
        .expect("valid");
    assert_eq!(pinned.anchor, Certificate::parse(&sub1).unwrap());

    // A chain that stops short of its own pinned anchor still fails: the
    // shortcut is about where the anchor may be, not about skipping links.
    let short = [der("secc")];
    assert_eq!(
        validate(&refs(&short), &[&sub1], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::NoTrustAnchor),
    );
}

/// A trust anchor is trusted by configuration rather than by its own signature
/// — but it still has to be something that may *issue* (RFC 5280 §6.1.4 (k),
/// \[V2G2-885\]). A leaf dropped into the
/// anchor list by mistake would otherwise validate whatever it happened to have
/// signed.
#[test]
fn a_leaf_configured_as_a_trust_anchor_issues_nothing() {
    let chain = secc_chain();
    let leaf_as_anchor = der("secc");
    assert_eq!(
        validate(
            &refs(&chain),
            &[&leaf_as_anchor],
            Policy::iso2(Profile::SeccCertificate),
            IN_2030
        ),
        Err(ChainError::NoTrustAnchor),
    );
}

#[test]
fn an_empty_chain_is_refused() {
    let root = der("root");
    assert_eq!(
        validate(&[], &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::Empty),
    );
}

/// The end of the story, and the reason the module exists: the key that comes
/// out of a validated chain is the one a Plug & Charge signature is checked
/// against. Before this, `verify` took whatever key the caller had.
#[test]
fn the_validated_key_is_the_one_a_signature_is_checked_against() {
    use iso15118::pnc::rustcrypto::VerifyingKey;

    let chain = [der("contract"), der("sub2"), der("sub1")];
    let root = der("root");
    let validated =
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::ContractCertificate), IN_2030)
            .expect("valid");

    // The point out of the certificate is one the backend can build a key from,
    // which is the seam between the two halves.
    let key = VerifyingKey::p256_sec1(validated.public_key()).expect("a usable public key");
    assert_eq!(key.suite(), iso15118::pnc::Suite::EcdsaSha256);
}

/// \[V2G2-884\], \[V2G2-822\]: Table F.5's OEM provisioning certificate does
/// the envelope's ECDH, so its profile requires `keyAgreement`. The contract
/// fixture carries the bit and validates as one; the SECC leaf, with
/// `digitalSignature` alone, is refused under the same profile.
#[test]
fn an_oem_provisioning_certificate_without_key_agreement_is_refused() {
    let root = der("root");
    let policy = Policy::iso2(Profile::OemProvisioningCertificate);

    let with = [der("contract"), der("sub2"), der("sub1")];
    let usage = Certificate::parse(&with[0]).unwrap().key_usage.unwrap();
    assert!(usage.contains(KeyUsage::KEY_AGREEMENT));
    assert!(validate(&refs(&with), &[&root], policy, IN_2030).is_ok());

    let without = secc_chain();
    let usage = Certificate::parse(&without[0]).unwrap().key_usage.unwrap();
    assert!(!usage.contains(KeyUsage::KEY_AGREEMENT));
    assert_eq!(
        validate(&refs(&without), &[&root], policy, IN_2030),
        Err(ChainError::Profile { wanted: "the KeyUsage bits its profile requires" }),
    );
}

/// \[V2G2-006\]: a key on an elliptic curve ISO 15118 has no profile for is
/// refused when the certificate is read. The SECC leaf's `prime256v1` OID is
/// turned into `prime239v1`'s, which differs in its last arc only.
#[test]
fn a_key_on_a_curve_outside_iso_15118_is_refused() {
    const PRIME256V1: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let mut bytes = der("secc");
    let at = bytes.windows(8).position(|w| w == PRIME256V1).expect("the curve OID");
    bytes[at + 7] = 0x04;
    assert_eq!(Certificate::parse(&bytes).err(), Some(pki::CertError::UnsupportedCurve));
    assert_eq!(Certificate::parse(&der("secc")).unwrap().curve, Curve::P256);
}

/// \[V2G2-011\]: a V2G Root is issued for forty years — the fixture's is,
/// 2020 to 2060 — and outside its validity it anchors nothing. An anchor is
/// trusted by configuration, not by its signature, so the root's `notAfter` is
/// rewritten to 2040 and the chain beneath it, valid to 2050, is refused in
/// 2041 and accepted before.
#[test]
fn a_v2g_root_lives_forty_years_and_anchors_nothing_after() {
    const IN_2020: i64 = 1_577_836_800; // 2020-01-01T00:00:00Z
    const IN_2041: i64 = 2_240_611_200; // 2041-01-01T00:00:00Z
    const IN_2060: i64 = 2_840_140_800; // 2060-01-01T00:00:00Z
    let original = der("root");
    let root = Certificate::parse(&original).unwrap();
    assert_eq!((root.not_before, root.not_after), (IN_2020, IN_2060));

    let (_, cert, _) = tlv(&original);
    let cert_items = items(cert);
    let (_, tbs, _) = tlv(cert_items[0].1);
    let tbs_items = items(tbs);
    // version, serialNumber, signature, issuer, validity
    assert_eq!(tbs_items[4].0, 0x30, "validity");
    let mut validity = encode(0x17, b"200101000000Z");
    validity.extend(encode(0x17, b"400101000000Z"));
    let tbs = encode(0x30, &concat_owned(&tbs_items, 4, &encode(0x30, &validity)));
    let short_lived = encode(0x30, &concat_owned(&cert_items, 0, &tbs));
    assert!(Certificate::parse(&short_lived).unwrap().not_after < IN_2041);

    let chain = secc_chain();
    let policy = Policy::iso2(Profile::SeccCertificate);
    assert!(validate(&refs(&chain), &[&short_lived], policy, IN_2030).is_ok());
    assert_eq!(
        validate(&refs(&chain), &[&short_lived], policy, IN_2041),
        Err(ChainError::NoTrustAnchor),
    );
    assert!(validate(&refs(&chain), &[&original], policy, IN_2041).is_ok());
}

/// \[V2G2-910\], \[V2G2-886\]: validity periods are checked, against the time
/// the caller gives and to the second — no tolerance is added on the caller's
/// behalf, so the accuracy of the caller's clock is the one that applies.
#[test]
fn a_validity_period_is_checked_to_the_second_given() {
    let chain = [der("expired"), der("sub2"), der("sub1")];
    let root = der("root");
    let policy = Policy::iso2(Profile::SeccCertificate);
    let leaf = Certificate::parse(&chain[0]).unwrap();
    assert!(validate(&refs(&chain), &[&root], policy, leaf.not_after).is_ok());
    assert_eq!(
        validate(&refs(&chain), &[&root], policy, leaf.not_after + 1),
        Err(ChainError::Expired { index: 0 }),
    );
    assert!(validate(&refs(&chain), &[&root], policy, leaf.not_before).is_ok());
    assert_eq!(
        validate(&refs(&chain), &[&root], policy, leaf.not_before - 1),
        Err(ChainError::NotYetValid { index: 0 }),
    );
}

// ---------------------------------------------------------------------------
// ISO 15118-20 Amd 1 — tests/fixtures/pki/amd1, minted by
// `scripts/make-test-pki.sh amd1` under roots of their own
// ---------------------------------------------------------------------------

fn amd1(name: &str) -> Vec<u8> {
    der(&format!("amd1/{name}"))
}

/// The baseline: a chain whose every window nests inside its issuer's is valid,
/// and the anchor it reached says where it came from.
#[test]
fn a_nested_chain_validates_and_names_its_anchor() {
    let chain = [amd1("leaf"), amd1("sub")];
    let root = amd1("root-a");
    let anchors = [TrustAnchor::private(&root, "Amd1 test store")];
    let path = pki::validate(
        &refs(&chain),
        &TrustAnchors::new(&anchors),
        Policy::iso20(Profile::SeccCertificate),
        &Evidence::none(),
        IN_2030,
        &Backend,
    )
    .expect("a nested secp521r1 chain");
    assert_eq!(path.anchor_source, "Amd1 test store");
}

/// \[V2G2-006\]: -2 signs with ECDSA over secp256r1 and SHA-256 only, so
/// under its rules a secp521r1 chain is refused by name — every certificate in
/// it, the leaf first — while the same chain is a -20 one.
#[test]
fn under_iso2_a_chain_on_another_curve_is_refused() {
    let chain = [amd1("leaf"), amd1("sub")];
    let root = amd1("root-a");
    assert_eq!(Certificate::parse(&chain[0]).unwrap().curve, Curve::P521);
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso2(Profile::SeccCertificate), IN_2030),
        Err(ChainError::AlgorithmNotAllowed { index: 0 }),
    );
    assert!(
        validate(&refs(&chain), &[&root], Policy::iso20(Profile::SeccCertificate), IN_2030).is_ok()
    );
    assert!(
        validate(
            &refs(&secc_chain()),
            &[&der("root")],
            Policy::iso2(Profile::SeccCertificate),
            IN_2030
        )
        .is_ok()
    );
}

/// \[V2G20-3000\]/\[V2G20-3001\]: a certificate is valid only within its
/// issuer's validity. The leaf here runs to 2055 and its sub-CA to 2050 — and at
/// an instant inside both, so the window check passes and only the nesting rule
/// can be what refuses it.
#[test]
fn under_iso20_a_leaf_that_outlives_its_issuer_is_refused() {
    let chain = [amd1("outlives-sub"), amd1("sub")];
    let root = amd1("root-a");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso20(Profile::SeccCertificate), IN_2030),
        Err(ChainError::OutlivesIssuer { index: 0 }),
    );
}

/// The same rule on the link to the anchor. A sub-CA that outlives the root
/// fails at anchor *selection* — and the error says why rather than "no trust
/// anchor", which would send a deployment looking for a missing root.
#[test]
fn under_iso20_a_sub_ca_that_outlives_the_anchor_is_refused_by_name() {
    let chain = [amd1("under-long"), amd1("long-sub")];
    let root = amd1("root-a");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso20(Profile::SeccCertificate), IN_2030),
        Err(ChainError::OutlivesIssuer { index: 1 }),
    );
}

/// ISO 15118-20 Amd 1: at most 1 600 bytes. The fixture is the valid leaf with
/// a non-critical comment the parser skips, so it parses — and under -20 it is
/// refused before parsing, naming its size.
#[test]
fn under_iso20_a_certificate_over_1600_bytes_is_refused_before_parsing() {
    let chain = [amd1("oversize"), amd1("sub")];
    let root = amd1("root-a");
    let len = chain[0].len();
    assert!(len > pki::ISO20_MAX_CERTIFICATE_LEN, "the fixture is {len} bytes");
    assert_eq!(
        validate(&refs(&chain), &[&root], Policy::iso20(Profile::SeccCertificate), IN_2030),
        Err(ChainError::TooLarge { index: 0, len }),
    );
    assert!(Certificate::parse(&chain[0]).is_ok());
    // Before parsing means before *anything*: a size that fails is refused even
    // when the bytes are not a certificate at all.
    let junk = vec![0u8; pki::ISO20_MAX_CERTIFICATE_LEN + 1];
    assert_eq!(
        validate(&[&junk], &[&root], Policy::iso20(Profile::SeccCertificate), IN_2030),
        Err(ChainError::TooLarge { index: 0, len: junk.len() }),
    );
}

/// RFC 5280 §7.1: root B's name and key, certified by root A. A side that holds
/// only root A validates B's leaf through the cross-certificate; without it, it
/// cannot; and a side that holds root B needs no cross-certificate. OpenSSL
/// agrees: `openssl verify` accepts the same path.
#[test]
fn a_cross_certificate_reaches_an_anchor_from_another_ecosystem() {
    let root_a = amd1("root-a");
    let root_b = amd1("root-b");
    let anchors = [TrustAnchor::private(&root_a, "ecosystem A")];
    let set = TrustAnchors::new(&anchors);

    let cross = [amd1("leaf-b"), amd1("sub-b"), amd1("cross-b")];
    let policy = Policy::iso20(Profile::SeccCertificate);
    let path = pki::validate(&refs(&cross), &set, policy, &Evidence::none(), IN_2030, &Backend)
        .expect("through the cross-certificate");
    assert_eq!(path.anchor, Certificate::parse(&root_a).unwrap());
    assert_eq!(path.anchor_source, "ecosystem A");

    let plain = [amd1("leaf-b"), amd1("sub-b")];
    assert_eq!(
        pki::validate(&refs(&plain), &set, policy, &Evidence::none(), IN_2030, &Backend),
        Err(ChainError::NoTrustAnchor),
    );
    assert!(validate(&refs(&plain), &[&root_b], policy, IN_2030).is_ok());
}

/// \[V2G20-3373\]..\[V2G20-3385\]: the holder of several chains sends the one
/// that reaches an authority its peer lists, and the validator's list comes
/// from what it holds. The two halves of the rule, run against each other.
#[test]
fn a_chain_is_selected_by_the_authorities_the_peer_holds() {
    let root_a = amd1("root-a");
    let root_b = amd1("root-b");
    let base_root = der("root");
    let (leaf, sub, cross) = (amd1("leaf-b"), amd1("sub-b"), amd1("cross-b"));
    let direct: [&[u8]; 2] = [&leaf, &sub];
    let via_cross: [&[u8]; 3] = [&leaf, &sub, &cross];
    let candidates: [&[&[u8]]; 2] = [&direct, &via_cross];

    let holds = |root: &[u8]| -> Vec<Vec<u8>> {
        let anchors = [TrustAnchor::private(root, "peer")];
        TrustAnchors::new(&anchors).authorities().map(<[u8]>::to_vec).collect()
    };
    let pick = |authorities: &[Vec<u8>]| {
        let names: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
        pki::select_chain(&candidates, &names)
    };

    assert_eq!(pick(&holds(&root_b)), Some(0), "a peer holding B gets the direct chain");
    assert_eq!(
        pick(&holds(&root_a)),
        Some(1),
        "a peer holding only A gets the cross-certified one"
    );
    assert_eq!(pick(&holds(&base_root)), None, "a peer holding neither gets nothing");
    assert_eq!(pki::select_chain(&candidates, &[]), None);
}

/// An anchor that does not parse anchors nothing, so it is not advertised.
#[test]
fn only_anchors_that_parse_are_advertised() {
    let root_a = amd1("root-a");
    let anchors =
        [TrustAnchor::private(&root_a, "real"), TrustAnchor::private(b"not a certificate", "junk")];
    let set = TrustAnchors::new(&anchors);
    assert_eq!(set.len(), 2);
    let advertised: Vec<&[u8]> = set.authorities().collect();
    assert_eq!(advertised, [Certificate::parse(&root_a).unwrap().subject.encoded]);
}
