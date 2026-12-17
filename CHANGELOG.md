# Changelog

Notable changes, newest first. This project is pre-1.0: the minor version is the
breaking one, and it is bumped whenever the public API changes.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versioning follows [Cargo's pre-1.0 semver](https://doc.rust-lang.org/cargo/reference/semver.html).

## [0.12.0] — 2026-12-17

### Changed

- `exi::BitWriter::write_bits` and `write_bytes` write nothing when the value
  does not fit, and return `ExiError::OutputFull`; they used to fill the buffer
  first. `encode_growing` retries either way.

### Performance

- The EXI bit reader and writer move up to a byte per step instead of a bit, and
  aligned byte runs are copied whole: -20 messages encode up to 30 % faster.
- `ExiDocument::to_vec` starts from 256 bytes instead of 4 KiB, so a queued
  message holds what it needs rather than 4 KiB.

### Added

- Kani proofs that the bit writer's output reads back unchanged at any
  alignment, and that `Connection`'s receive buffer never holds more than one
  frame (`split_frame`'s incomplete case, every ceiling).
- `tests/x509_limbo.rs` checks the tally the verification page states.
- The embedded page states what fixed storage at schema maxima would cost
  (0.3–0.9 KB for loop messages, 858 KB and 4.2 MB for -2's and -20's
  schedules); the code generator prints it per message (`--sizes`).

### Fixed

- The verification page's x509-limbo tally: 8 815 agree and 947 are listed,
  not 8 800 and 962 (a count from before revocation checking).

## [0.11.1] — 2026-12-17

### Fixed

- The `din` module's documentation opens with what the feature does not do:
  DIN SPEC 70121 runs without TLS and its `EVCCID` is replayable.

## [0.11.0] — 2026-12-17

**DIN SPEC 70121's message set, every cited requirement asserted by a test, and
the defects that work found.** The API is additive (`cargo semver-checks`: no
update required); the **behaviour** is stricter in the ways below, each of
which still compiles.

### Changed — stricter, and silent at compile time

- **`Profile::OemProvisioningCertificate` requires `keyAgreement`** beside
  `digitalSignature`, under both generations \[V2G2-822\] \[V2G20-822\]. Its
  key is the static half of the contract-key envelope's ECDH. Hubject's
  published test pool omits the bit on all ten of its OEM provisioning leaves;
  they are now refused with `ChainError::Profile`, and validate under
  `Profile::Unchecked`.
- **`Profile::ContractCertificate` under `Policy::iso2` requires
  `keyAgreement`** too: -2's `CertificateUpdate` does its ECDH with the contract
  key \[V2G2-821\] \[V2G2-822\]. Unchanged under `Policy::iso20`.
- **`Policy::iso2` accepts secp256r1 with `ecdsa-with-SHA256` only**
  \[V2G2-006\]: any other curve or signature algorithm anywhere in the path is
  `ChainError::AlgorithmNotAllowed`. P-521 chains validated under -2 before.
- **The -2 ordering graph reads two response fields.** After
  `ReceiptRequired = true` only `MeteringReceiptReq` (or the stop) may follow,
  and an unrequested receipt is refused \[V2G2-575\] \[V2G2-577\]
  \[V2G2-795\]; after `EVSEProcessing = Ongoing` only the same request may
  \[V2G2-688\]; after `PowerDeliveryReq(Renegotiate)` only
  `ChargeParameterDiscoveryReq` \[V2G2-813\]; a DC contract session returns to
  parameter discovery from the charge loop only directly after a metering
  receipt \[V2G2-797\]. `Flow::responded` feeds them; the drivers call it.
- **An ISO 15118-20 `FAILED_*` ends the communication** on both sides
  \[V2G20-2220\] \[V2G20-2222\]: `evcc::Close::Failed` and `secc::Close::Failed`.
  -2 still waits for `SessionStopReq`.

### Fixed

- The ongoing timer started at the first request of a processing loop; it now
  starts at the first `Ongoing` response, received or sent \[V2G2-710\]
  \[V2G2-712\] \[V2G20-710\] \[V2G20-712\]. Cable check and pre-charge still
  count from their first request \[V2G2-700\] \[V2G2-704\].
- Both drivers kept that timer running after `EVSEProcessing = Finished`, so a
  vehicle taking its time over the next request was closed, or refused, as
  overdue \[V2G2-703\] \[V2G2-711\] \[V2G2-713\] \[V2G20-2101\] \[V2G20-2102\].
- The station stopped its communication-setup timer at the handshake instead
  of at `SessionSetupRes`, giving a silent vehicle 60 s instead of 18 s
  \[V2G2-716\] \[V2G20-716\].
- Citations corrected: -20 `verify_with` cited \[V2G2-771\] for
  \[V2G20-771\]; a chain test cited \[V2G2-923\] (TLS) for \[V2G2-924\];
  `sdp::Event::Conflict` misread \[V2G2-144\].
- `p521` floor 0.14.1 (RUSTSEC-2026-0662); the lockfile takes `serde_json`
  1.0.157 and `url` 2.5.9 (dev-dependencies only).

### Added

- **`din`** (off by default): DIN SPEC 70121's message set, generated from the
  `urn:din:70121:2012` schemas, as `iso15118::din` and `Message::Din` under
  `Protocol::Din70121`. 81 of 81 grammars and 35 of 35 messages agree with
  `exificient`, documents and fragments; the 198 captured DIN frames re-encode
  byte for byte; fuzzed in `messages` and `fragments`. **Unauthenticated**: no
  TLS, and `EVCCID` is replayable. No driver negotiates DIN: its ordering graph
  and timers are in the DIN text.
- `session::iso2::receipt_required`, `session::iso2::processing_ongoing`,
  `Sequencer::receipt_required`, `Sequencer::processing_ongoing`,
  `Flow::responded`.
- Every requirement cited in `src/` is named by a test that asserts it — 111
  of ISO 15118-2 and 90 of ISO 15118-20 — and `cargo test --test claims` fails
  on one that is not. `scripts/requirement-coverage.sh` reports both
  generations.
- The `fragments` fuzz target covers the two `AC_DER` sets.

## [0.10.0] — 2026-12-06

**The OCSP request, built and never sent.** Additive.

### Added

- `pki::CertId` and `CertId::to_request`: the RFC 6960 `OCSPRequest` for one
  certificate, byte-identical to `openssl ocsp -reqout`'s for SHA-1, SHA-256,
  SHA-384 and SHA-512. `CertId::of` hashes a certificate's issuer with the
  backend; `CertId::new` takes the four values of OCPP's `OCSPRequestData`.
  One request, unsigned, no nonce (RFC 9919 §3.1.1); sending it is the
  caller's. `CertIdError`, `ocsp::MAX_SERIAL_LEN`.
- `HashAlgorithm::digest_len`.
- The `revocation` fuzz target also builds requests from arbitrary input.

### Changed

- The relay limitation names both generations and the back end
  (`pnc`, `GenChallenge`, the site).
- crates.io keywords: `ev-charging` and `plug-and-charge` replace `ev` and
  `charging`.

## [0.9.0] — 2026-11-10

**Revocation status in path validation; ISO 15118-20 timers and Plug & Charge
cryptography from the 2022 text.** Breaking.

### Breaking

- `pki::validate(chain, anchors, policy, &Evidence, now, backend)`: OCSP
  responses and CRLs are an argument; no path-only call remains. An SECC chain
  under a public anchor needs good status for every Sub-CA (-2, \[V2G2-873\])
  or every certificate (-20, \[V2G20-2416\]).
- `TrustAnchor::new` → `TrustAnchor::public` / `TrustAnchor::private`.
- The backend implements `pki::Hasher` (SHA-1/256/384/512) beside `VerifyWith`;
  `pnc-rustcrypto` adds `sha1`.
- `ChainError::Expired` is after `notAfter` only; new `NotYetValid`, `Revoked`,
  `EvidenceRejected`, `StatusMissing`.
- `Validated` adds `standing` and `environment`; `intermediates` ends at the
  certificate the anchor issued.
- `SeccConfig::charge_loop_sequence_timeout`, default 0,5 s after an ISO 15118-20
  `*_ChargeLoopRes` (Tables 216–219, \[V2G20-1502\]).
- `pnc::envelope` → `envelope::iso2` (the -2 functions, unchanged) and
  `envelope::iso20`; `KeyAgreement` stays in `envelope`.
- `Hash::digest` returns `Result` (a backend may lack SHAKE256).
- `rustcrypto::AgreementKey` is an enum: `p256`, `p521`, `x448` (was `new`).
- `pnc::iso20::SUITES` is `[EcdsaSha512, Ed448]`; `iso20::sign` and `verify`
  refuse `EcdsaSha256` \[V2G20-2473\].
- Under `Rules::Iso20`, a secp256r1 certificate, one signed other than with its
  curve's -20 algorithm, or one carrying an extension outside Annex B is refused
  (`ChainError::AlgorithmNotAllowed`, `CertError::ExtensionNotAllowed`;
  \[V2G20-2322\], \[V2G20-2323\]). `Policy` gains `algorithms`.
- `Certificate` adds `ocsp_signing`, `ocsp_no_check`, `alt_public_key`,
  `subject_key_id`, `signature_algorithm`, `annex_b_extensions_only`;
  `Curve::Ed448`, `Suite::Ed448`.

### Changed

- ISO 15118-20 timers per Tables 214–223: DC pre-charge 10 s / 9 s (was
  7 s / 5 s); charge loop 500 ms / 250 ms (was 250 ms / 25 ms); `Authorization`,
  `AuthorizationSetup`, `ScheduleExchange`, `PowerDelivery`,
  `MeteringConfirmation` 2 s / 1,5 s (was 5 s / 4,5 s); authorization `Ongoing`
  60 s / 55 s (was 180 s / 175 s; raise with `LoopBudgets::authorization`).
- A critical `ExtendedKeyUsage` is accepted (RFC 5280 §4.2.1.12); an empty one
  is refused.

### Added

- `pki::ocsp`, `pki::crl`, `pki::status`: RFC 6960 responses and RFC 5280 CRLs,
  verified, never fetched.
- `envelope::iso20`: `SECP521_EncryptedPrivateKey` and `X448_EncryptedPrivateKey`
  (ECDH, SHA-512 concatenation KDF, AES-GCM-256, PCID/SKI AAD), `open` and `seal`
  \[V2G20-2492\]–\[V2G20-2510\], \[V2G20-2535\].
- Ed448 certificates (RFC 8410), the Ed448/SHAKE256 XMLDSig suite, the OEM
  certificate's X448 `subjectAltPublicKeyInfo`; `pnc::Algorithms`
  \[V2G20-2319\], \[V2G20-2320\].
- `envelope::tpm`: the contract key for a vehicle with TPM 2.0 — `seal` (the
  outer duplication wrapper under the vehicle's storage key, seeded by the TPM's
  KDFe), `import_inputs` (`TPM2_Import`'s arguments), `applies` / `tpm_info`
  from the OEM certificate's `SubjectInfoAccess` (\[V2G20-2518\]–\[V2G20-2523\],
  \[V2G20-2594\]–\[V2G20-2596\]); `Certificate::tpm_storage_key`,
  `tpm_policy_digest`. `scripts/verify-tpm-import.sh`: `swtpm` imports what the
  crate seals and signs with it.
- Feature `pnc-rustcrypto-ed448` (Ed448, X448, SHAKE256; pre-release
  `ed448-goldilocks`, `x448`); `pnc-rustcrypto` adds `aes-gcm`, `hmac`, `cfb-mode` and P-521 ECDH.
- `tests/iso20_crypto.rs` over vectors from `cryptography` and OpenSSL
  (`scripts/make-test-pki.sh iso20-crypto`); the Amd 1 fixtures are re-minted on
  secp521r1.
- `pnc::iso2::response_code`, `pnc::iso20::response_code`.
- `tests/revocation.rs` over OpenSSL-minted fixtures
  (`scripts/make-test-pki.sh revocation`); x509-limbo passes CRLs as evidence.
- Fuzz targets `revocation` and `envelope`.
- `scripts/verify-citations.sh` checks `[V2G20-nnnn]`.

### Fixed

- A `FAILED`-termination comment cited \[V2G20-1502\]; it is
  \[V2G20-2220\]/\[V2G20-2222\].

## [0.8.0] — 2026-11-09

**`pnc::pki` checked against x509-limbo, and two length bounds proved.** No API
change.

### Fixed

- **`pnc::pki` refuses a certificate carrying any extension twice**
  (`CertError::DuplicateExtension`, RFC 5280 §4.2); before, only a second
  `KeyUsage` or `BasicConstraints` was refused. Found by x509-limbo. A behaviour
  change that compiles: such a certificate, and any chain holding one, now fails.

### Added

- `tests/x509_limbo.rs` with `scripts/fetch-x509-limbo.sh`: every x509-limbo case
  on an ISO 15118 curve reaches limbo's verdict or is listed with its reason in
  `tests/x509_limbo/divergences.tsv` (at `519f4bc`: 8 800 agree, 962 listed).
  Local; skips without the suite.
- Kani proofs for `v2gtp::split_frame` / `write_frame` and the EXI `BitReader`
  (`cargo kani`, local).

### Changed

- CI: no scheduled jobs — beta clippy and the hour-long fuzz run are a manual
  `workflow_dispatch`; `cargo semver-checks` runs on pull requests.
- `cargo-deny` ignores RUSTSEC-2026-0440 (`astral-tokio-tar` unmaintained,
  dev-only via `testcontainers`).

## [0.7.0] — 2026-11-03

**Live peers.** This crate runs whole sessions against Josev in both roles
and against EVerest's station, Plug & Charge included; the first of them found
a -20 sequencing defect.

### Added

- `session::iso20::Sequencer::accept_processing` and
  `session::iso20::power_delivery_ongoing`: the sequencer is told whether a
  request said `EVProcessing = Ongoing`.
- Live peers, in Linux containers, through `examples/v2g_node` — the engines
  on a real link (SDP over a veth pair, then TCP; TLS through `socat`, so no
  TLS code in the crate or its dependencies):
  - `tests/josev.rs`: Josev 0.31.2, our EVCC at its SECC and its EVCC at ours,
    -2 and -20, AC and DC.
  - `tests/everest.rs`: EVerest's SIL station (everest-demo `2025.10.0`), our
    EVCC — -2 and -20 DC over TCP, -2 over TLS 1.2, and -2 Plug & Charge,
    where EVerest verifies the signature this crate made.

  Each skips by name without Docker and has its own CI job.
  `tests/v2g_node_loopback.rs` runs the node's vehicle and station against
  each other on every `cargo test`. New dev-dependency: `testcontainers`.

### Fixed

- **ISO 15118-20: a `PowerDeliveryReq(Start)` repeated after one that said
  `EVProcessing = Ongoing` was refused with `FAILED_SequenceError`.** Found by
  the first live session against Josev, whose vehicle sends the repeat. Both
  drivers now admit it — and only it: a `Start` after a `Start` that said
  `Finished`, or once the charge loop has begun, is still refused. A behaviour
  change that compiles: a station that relied on the refusal will now see the
  repeat as `Event::Request`.

## [0.6.0] — 2026-11-01

**ISO 15118-20 that deployed peers accept, and Amendment 1.** The -20 handshake
now uses the per-message-set namespaces real vehicles and stations use; Amd 1's
AC_DER sets and MCS are supported; a pantograph session runs the DC safety
phases. Breaking: see Migration.

### Added

- **AC_DER (Amd 1):** features `iso20-ac-der-iec` / `iso20-ac-der-sae` (in
  `iso20`), modules `iso20::ac_der_iec` / `ac_der_sae`, `Message::Iso20AcDerIec`
  / `Iso20AcDerSae`, `PayloadType::Part20AcDerIec` (`0x8010`) / `Part20AcDerSae`
  (`0x8011`, values from EVerest; Amd 1's table is not public).
- `Service::{AcDerIec, AcDerSae}` (ids 10, 11, AC flow) and `Service::Mcs`
  (ids 8, 9, DC message set and flow); `bidirectional` for 9, 10, 11.
- `Iso20Set`, `SupportedAppProtocolReq::advertising_with`,
  `AppProtocol::{for_iso20_set, iso20_set}`, `app_protocol::DEFAULT_ISO20_SETS`,
  `EvccConfig::iso20_sets`, `SeccConfig::iso20_sets`, `negotiate_with`,
  `Negotiated::iso20_set`, `Secc::iso20_set`, `Evcc::iso20_set`,
  `Iso20Set::is_compiled`.
- `session::LoopBudgets` with `EvccConfig::loop_budgets` /
  `SeccConfig::loop_budgets`: the authorization and `..._Ongoing` loop budgets;
  the DC isolation test and pre-charge are not overridable.
- `session::ResumeError`; `Sequencer::admits` and `Service::admits`.
- `requests()` on every generated `Document` and on `iso2::BodyChoice`. All 51
  requests have a refusal that encodes.
- `pnc::pki` Amd 1 rules: `Rules`, `Policy::{iso2, iso20}`,
  `ISO20_MAX_CERTIFICATE_LEN` (1 600 bytes), validity nested in the issuer's
  \[V2G20-3000\]/\[V2G20-3001\], `TrustAnchor` / `TrustAnchors` with provenance,
  `Validated::anchor_source`, `TrustAnchors::authorities`, `select_chain`
  (cross-certificates, RFC 5280 §7.1).
- Tests: Hubject's public test PKI (`tests/pki_pool.rs`, `ISO15118_PKI_POOL`),
  the capture replay (`tests/captures.rs`), stated counts (`tests/claims.rs`).
- Tooling: schemas pinned by SHA-256 (`scripts/schemas.sha256`),
  `scripts/verify-captures.sh`, `scripts/requirement-coverage.sh`; verification
  scripts fail when README or site state a different total.
- Releases ship a CycloneDX SBOM and a build-provenance attestation, made after
  the `.crate`'s SHA-256 matches crates.io's; weekly clippy on beta.
- `SECURITY.md`.

### Changed

- ⚠️ The -20 handshake namespace: `Protocol::from_namespace` accepts the six
  message-set namespaces (`…:-20:DC`, `AC`, `WPT`, `ACDP`, `AC-DER-IEC`,
  `AC-DER-SAE`), not `…:-20:CommonMessages`; `advertising` offers -20 as DC then
  AC, shifting later schema ids. `FromStr` still parses the old string.
- ⚠️ A -20 session refuses a request from a message set it did not select, with
  `FAILED_SequenceError`. `DC_ACDP` admits both the DC and ACDP sets.
- ⚠️ `Secc::resume` refuses in a -2 session or before the handshake and leaves
  the session id unchanged.
- `Flow::loop_timeout(role, budgets)`; `Flow::resume`, `Evcc::resume` and
  `Secc::resume` return `Result<(), ResumeError>`.
- `pnc::pki::validate` takes `&TrustAnchors` and a `Policy`; `ChainError` gains
  `TooLarge` and `OutlivesIssuer`.
- `Service::from_service_id` maps 8–11; `PayloadType::Reserved` excludes
  `0x8010`/`0x8011`; `iso20` includes the AC_DER sets.
- The ISO schemas are fetched into `concepts/reference/` (gitignored), not `specs/`.

### Security

- ⚠️ A `DC_ACDP` (pantograph) session could reach `PowerDelivery(Start)` without
  `CableCheck` or `PreCharge`, and skip `WeldingDetection`. It now runs the DC
  safety sequence; `VehicleCheckOut` is legal after `WeldingDetection`.

### Removed

- `SupportedAppProtocolReq::advertised_protocol` — the EVCC resolves the
  schema id against the request it sent.

### Fixed

- No -20 session could be negotiated with a deployed peer (the namespace above).
- `PayloadType::is_exi` and `belongs_to` know the AC_DER payload types.
- Documentation of a loop-budget override that did not exist; of
  `Event::Refused` (use `Message::refusal`); of service ids 8–11; the SDP-race
  citations (arXiv 2404.06635, 2601.15515).
- Four untested -20 refusals; four `clippy::assert_is_empty` lints.
- `src/generated/mod.rs` and `iso20/mod.rs` are generated by `scripts/generate.sh`.

### Migration

| 0.5 | 0.6 |
|---|---|
| `Protocol::from_namespace("urn:iso:std:iso:15118:-20:CommonMessages")` | `None` — use a set namespace, e.g. `Iso20Set::Dc.namespace()` |
| `advertising(p)`: -20 is one entry | one entry per set (DC, AC); `advertising_with(p, &[Iso20Set::…])` |
| `SupportedAppProtocolReq::advertised_protocol(protocols, id)` | `req.protocol_for_schema_id(id)` on the request sent |
| `flow.loop_timeout(role)` | `flow.loop_timeout(role, LoopBudgets::default())` |
| `flow.resume(t)` → `bool` | `flow.resume(t)?` → `Result<(), ResumeError>` |
| `evcc.resume(t)` → `()` | `evcc.resume(t)?` |
| `secc.resume(id, t)` → `()` | `secc.resume(id, t)?`; for -2 `secc.join_session(id)` |
| `pki::validate(chain, &[root_der], Profile::X, now, &v)` | `pki::validate(chain, &TrustAnchors::new(&[TrustAnchor::new(root_der, "source")]), Policy::iso2(Profile::X), now, &v)` |
| `match` on `Service`, `Message`, `PayloadType`, `ChainError` | new variants: `Service::{AcDerIec, AcDerSae, Mcs}`, `Message::{Iso20AcDerIec, Iso20AcDerSae}`, `PayloadType::{Part20AcDerIec, Part20AcDerSae}`, `ChainError::{TooLarge, OutlivesIssuer}` |
| `Validated { leaf, intermediates, anchor }` | adds `anchor_source` |
| `EvccConfig { .. }` / `SeccConfig { .. }` literals | add `loop_budgets`, `iso20_sets` — or `..Default::default()` |
| `Negotiated { protocol, schema_id, minor_deviation }` | adds `iso20_set` |
| A `DC_ACDP` session going straight to `PowerDelivery(Start)` | send `CableCheckReq` and `PreChargeReq` first, `WeldingDetectionReq` after |

## [0.5.0] — 2026-09-13

**Interoperability with the field.** The codec wrote repeated string values as
EXI string-table references, which `exificient` and Canonical EXI both require
and no deployed implementation can read — `libcbv2g`, the codec EVerest ships,
has no value table and returns `EXI_ERROR__STRINGVALUES_NOT_SUPPORTED`. Every
Plug & Charge signature this crate produced was therefore unverifiable by a real
peer, and four real captured RiseV2G authorizations were rejected. They now
verify, and 3 538 captured messages from three independent implementations
re-encode byte for byte.

A station can also now always answer a refusal. Every request in both
generations has a response that carries the prescribed `ResponseCode` and
encodes, which is the defect behind CVE-2026-54170 in a peer implementation.

### Added

- `exi::ValueCoding` — whether the encoder may write a repeated string value as
  a string-table reference. `Literal` is the default and is what the field can
  read; `Referenced` is what `exificient` and Canonical EXI produce.
- `ExiDocument::to_slice_with` and `to_vec_with`; `encode_fragment_with`,
  `to_fragment_with` and the `xmldsig` equivalents on every generated type.
- `minimal()` on every generated type — the smallest value the schema permits.
- `refusal(code)` on every message choice and `Document`, and `Message::refusal`:
  the response that refuses a request, with every other field at the schema's
  minimum so that it always encodes.
- `session::iso20::EnergyTransfer` — the selected flow *and* whether it is
  bidirectional, which the service id carries and `Service` deliberately does
  not. `Sequencer::energy_transfer` and `Sequencer::is_bidirectional` read it.
- `pnc::iso2::verify_with` and `pnc::iso20::verify_with` — verification pinned
  to one `ValueCoding` rather than trying both.

### Changed

- **The encoder no longer writes string-table references.** Decoders still
  accept them, because a conforming peer may send them.
- `pnc::{iso2,iso20}::canonical_signed_info` is now `signed_info_bytes(signature,
  coding)`. The old name claimed a canonicalisation the field does not use.
- `pnc::{iso2,iso20}::verify` tries the field's coding and then Canonical EXI's.
  Both attempts check the same decoded `SignedInfo`; only the serialisation
  differs.
- `ExiDocument` requires `to_slice_with`; `to_slice`, `to_vec` and `to_vec_with`
  are provided.
- `session::iso20::Request::ServiceSelection` carries an `EnergyTransfer`, as do
  `Secc::resume`, `Evcc::resume` and `session::Flow::resume`.

### Removed

- `exi::ExiOptions`, and `Encoder::with_options` / `Decoder::with_options`. Its
  `valueMaxLength` and `valuePartitionCapacity` modelled an EXI options document
  ISO 15118 never sends, so neither had a reachable second value.

### Fixed

- Plug & Charge signatures interoperate: four captured RiseV2G authorizations
  verify, where none did.
- `v2gtp::write_frame` adds the header length with `checked_add`, matching
  `split_frame`. Unreachable in practice, and the same arithmetic as
  CVE-2026-54169 in a peer implementation.
- `pnc::pki::Profile::ContractCertificate` no longer says the contract-key
  envelope is unimplemented; `pnc::envelope` implements it.

## [0.4.0] — 2026-09-04

**The V2G PKI.** Certificate chains validate against ISO 15118's own Annex F
profiles and the encrypted contract private key can be taken out of its
envelope — the crate's largest named gap, now down to revocation. The spec
timers gain the half of ISO 15118-2's Table 109 that belongs to the answering
side; a stream fault ends the session instead of merely being reported; the
session state becomes storable; and Plug & Charge is refused on an unsecured
transport.

Twenty-two defects are fixed. Among them: an ISO 15118-20 authorization bypass,
a pause that could leave a cable live, a panic an unauthenticated peer could
trigger, and a stream fault that was reported without ending the session.

### Added

- `session::Role` — which side of the plug a budget belongs to. The V2G timing
  tables give the two roles *different* numbers for the same loop, so every loop
  budget is now asked for by role.
- The station's half of the timing tables, which was missing entirely:
  `SECC_COMMUNICATION_SETUP_PERFORMANCE_TIME` (18 s, \[V2G2-716\]),
  `SECC_ONGOING_PERFORMANCE_TIME` (55 s, \[V2G2-713\]),
  `SECC_CABLE_CHECK_PERFORMANCE_TIME` (38 s) and
  `SECC_PRE_CHARGE_PERFORMANCE_TIME` (5 s), all from Table 109 and Table 111,
  plus the -20 counterparts derived from them. The ordering within each pair is
  asserted at compile time.
- `secc::Event::Overdue` — the station ran out of deciding time and owes the
  vehicle a plain `FAILED` \[V2G2-713\]. Carries the request to answer. It
  replaces `Event::Refused` for that one request, because the vehicle did
  nothing wrong and `FAILED_SequenceError` would say otherwise.
- `secc::SeccError::NoSessionId` — refuses to answer `SessionSetupReq` with the
  all-zero placeholder, which \[V2G2-750\] forbids.
- `SupportedAppProtocolReq::advertised_protocol` — the inverse of the schema-id
  numbering `advertising` assigns, so the two directions cannot drift apart.
- `session::iso2::Phase::CertificateInstalled`.
- `PayloadType::Reserved`, `PayloadType::is_ignorable`, `PayloadType::belongs_to`
  and `Connection::ignored_frames` — the vocabulary \[V2G2-800\] needs.
- `session::Security`, `SeccConfig::security` and `EvccConfig::security` — the
  transport a session runs over, which the core cannot observe and which decides
  one rule that matters. It is the same type SDP negotiates (`sdp::Security` is
  now a re-export, not a twin), so the value flows from discovery into the
  session unchanged.
- `sdp::Response::answering` and `sdp::TlsPolicy` — the **station's** side of
  discovery, which ISO 15118-2 determines rather than leaves open:
  \[V2G2-625\] echoes the transport, \[V2G2-626\] answers a TLS request with TLS
  where it is supported, and \[V2G2-627\] *obliges* a station without TLS to
  answer one in plain. Only the vehicle's half existed, so every station on this
  crate was re-deriving a six-cell table from prose. `TlsPolicy::Required` is the
  row -2 does not spell out and -20 mandates.
- `tests/concepts.rs` — a guard over the maintainers' internal architecture
  notes: contiguous stable identifiers, no dangling citation or link, and the
  counts the prose states matching the entries there are. Skips when the
  gitignored `concepts/` directory is absent, which is what CI and every
  contributor see.
- `Message::ev_energy_status()` and `message::{EvEnergyStatus, MilliwattHours}` —
  the vehicle's state of charge, battery capacity, energy request and departure
  time read out of **either** generation into one small view, so a consumer above
  the protocol never names an EXI type. ISO 15118-2 hides a state of charge in
  `DC_EVStatus` across six requests and its energy figures in
  `ChargeParameterDiscoveryReq`; ISO 15118-20 puts one in `DisplayParameters` on
  every charge-loop message and the other in `ScheduleExchangeReq` or a dynamic
  control mode. Energy is exact integer milliwatt-hours — these numbers decide
  what a vehicle is sold — and a value in a unit that is not watt-hours is
  dropped rather than converted. Asked for by the `hems` workspace.
- Both halves of ISO 15118-2 Table 109's per-message timing, where only the
  vehicle's had existed: `SECC_MSG_PERFORMANCE_DEFAULT` (1,5 s),
  `SECC_MSG_PERFORMANCE_BACKEND` (4,5 s) and
  `SECC_MSG_PERFORMANCE_CURRENT_DEMAND` (**25 ms**), with
  `iso2::Request::performance_time` / `iso20::Request::performance_time` and
  `Secc::response_due()` to reach them. Performance times are not enforced and
  cannot be — missing one is the *peer* timing out, later, with nothing in this
  side's log — so what the engine owes the application is the number against the
  session clock. The 25 ms row is a constraint on where a DC charge loop's answer
  may come from, not on how tight the handler is.
- `Evcc::next_request_due()` and `iso20::EVCC_SEQUENCE_PERFORMANCE_TIME` — the
  vehicle's half of the same pair. \[V2G2-485\] and the thirty-odd clauses
  beside it give the EVCC 40 s from a response to have the next request out, and
  the station's `V2G_SECC_Sequence_Timeout` is twenty seconds behind that. The
  constant existed and nothing read it.
- `SeccConfig::max_pending_frames` and `EvccConfig::max_pending_frames` — the
  second reassembly ceiling, which the documentation had been telling constrained
  targets to lower while it was reachable only from `Connection::with_limits`.
- `secc::Close::Fatal` and `evcc::Close::Fatal` — the session ended because the
  byte stream stopped being one.
- `secc::SeccError::HandshakeRepeated` and `evcc::EvccError::AlreadyStarted` —
  the `supportedAppProtocol` handshake happens once \[V2G2-536\],
  \[V2G2-541\].
- `sdp::Event::Conflict` — a second, different, perfectly usable SDP answer. The
  refusals cover the answers a vehicle can *judge*; this covers the one it
  cannot, because a well-formed link-local answer offering exactly the requested
  security is indistinguishable from the real station's and the attacker's only
  job is to be first (arXiv 2512.15966 §3.2). The engine keeps listening after it
  has an answer and reports a second that disagrees; it deliberately does not
  decide.
- `session::Connection::reset_input` — drop what has arrived without discarding
  what is queued for the wire.
- **`pnc::pki` — the V2G PKI.** An allocation-free DER reader and X.509v3 parser
  over caller-owned bytes, RFC 5280 §6.1 basic path validation \[V2G2-885\],
  and the ISO 15118 Annex F certificate profiles:
  - `pki::validate` walks a chain to a configured trust anchor, checking every
    signature, every validity window, `BasicConstraints`, `pathLenConstraint`
    and `keyCertSign`, chaining issuer to subject by DER equality, and refusing
    a critical extension it cannot process — which RFC 5280 requires and Annex F
    quotes verbatim.
  - `pki::Profile` selects the Annex F table: `SeccCertificate`,
    `ContractCertificate`, `OemProvisioningCertificate`, or `Unchecked`. The
    profile is a *parameter* because \[V2G2-925\] makes it a validity
    condition — a chain that validates to the wrong root is exactly the failure
    that requirement names, and nothing in a certificate says which use it was
    issued for.
  - `MAX_PATH_LEN` = 3 \[V2G2-009\], counted over what arrived rather than
    over what is reached.
  - `pki::VerifyWith`, a sibling of `Verify` for a key that arrives *inside* the
    DER rather than in configuration, with `rustcrypto::Backend` implementing
    it. X.509's DER `ECDSA-Sig-Value` is converted to the raw `r ‖ s` pair
    inside the parser, so a backend implements one signature format for both a
    message and a certificate.
  - Time is seconds since the Unix epoch, supplied by the caller —
    deliberately not `session::Instant`, which is monotonic and cannot express a
    validity period.
  - **No revocation.** No OCSP, no CRL; the standard makes OCSP a recommendation
    because a charging vehicle cannot be assumed to reach a responder, and the
    answer belongs in the back end a station already talks to.
- **`pnc::envelope` — the contract private key, and the envelope it travels in.**
  `CertificateInstallationRes` and `CertificateUpdateRes` deliver a contract
  certificate *and its private key*, which is the one place in ISO 15118 where a
  secret crosses the wire:
  - `envelope::open` and `envelope::seal` do the one-pass ECDH of NIST
    SP 800-56A §6.2.2.2 \[V2G2-818\], the concatenation KDF with SHA-256 over
    the `OtherInfo` ISO 15118 pins, and AES-128-CBC with no padding
    \[V2G2-815\], \[V2G2-817\] — a private key is already a multiple of the
    block size, so \[V2G2-815\] NOTE 7 says there is none.
  - **\[V2G2-823\] is not optional.** `open` takes the contract certificate's
    public key and checks that the delivered scalar generates it, and there is
    no call that skips the check. A vehicle that installs an unchecked key has a
    contract it can never use and cannot diagnose: every signature it makes is
    valid, over the wrong key, and every station refuses it.
  - `envelope::KeyAgreement` and `envelope::Aes128Cbc` are traits, so the
    contract key can stay inside a secure element. `KeyAgreement` sits beside
    `Sign` rather than on it because \[V2G2-822\] makes key agreement a
    different capability on a different set of certificates —
    `rustcrypto::AgreementKey` is a separate type from `SigningKey` for that
    reason, and `rustcrypto::Aes128` is the cipher.
  - The randomness stays the caller's: sealing takes the ephemeral key and the
    IV, which \[V2G2-815\] requires to be random and never reused.
- `scripts/make-test-envelope.sh` — has **OpenSSL** do the ECDH, the KDF and the
  cipher, so `tests/envelope.rs` opens a `ContractSignatureEncryptedPrivateKey` a
  third implementation sealed. Every mistake that matters there is invisible to a
  crate testing itself: a counter left out of the KDF, `OtherInfo` in the wrong
  order, the digest truncated from the wrong end, the IV read off the tail.
- `PncError::{BadEnvelope, KeyMismatch}`.
- `scripts/make-test-pki.sh` — mints the V2G chains `tests/pki.rs` validates,
  with **OpenSSL**, so the certificates are DER a third implementation encoded.
  It found a defect on its first run. Validity windows are absolute dates, so the
  fixtures do not rot.
- A tenth fuzz target, `certificate`, over the crate's only hand-written parser.
  It asserts that every borrowed field lies inside the input, not merely that
  nothing panicked.
- `pnc::MAX_SIGNED_ELEMENTS` — \[V2G2-909\]'s limit of four signed elements,
  which the xmldsig schema ISO 15118 imports does not carry.
- `PncError::{TooManyReferences, ForbiddenField}`.
- `scripts/verify-citations.sh` — fetches the text of ISO 15118-2:2014(E) from
  the US FHWA rulemaking docket that publishes it in full, and checks that every
  one of the 101 `[V2G2-nnn]` this repository cites names a requirement the
  standard actually defines (of its 852). The evidence standard's third item — "a
  citation somebody actually read" — was the only one nothing checked.

### Changed

**Breaking.**

- `Flow::new` and `session::iso2::Sequencer::new` take a `Security`. The -2
  sequencer has no `Default` any more: the safe value is the restrictive one, and
  a `Default` would pick a side of a security decision for the caller.
- `PayloadType::from_u16` is infallible and returns `PayloadType` rather than a
  `Result`: a code outside Table 10's assignments is not a malformed *header*,
  and refusing to parse it discards the length field that makes the message
  skippable. `V2gtpError::UnknownPayloadType` is gone.
- `MessageError::Unsupported` splits into `NotForThisSession` (ignored) and
  `NoCodec` (reported). They were one variant covering two different faults.
- `Flow::loop_timeout`, `iso2::Phase::loop_timeout`, `iso20::Phase::loop_timeout`
  and both `Sequencer::loop_timeout` take a `session::Role`. There is no single
  right answer to return without one.
- `SeccConfig::setup_timeout` defaults to the station's own 18 s
  \[V2G2-716\] rather than the vehicle's 20 s.
- **`Evcc::handle_input` now takes a timestamp**, like `Secc::handle_input`. The
  old signature came with a documented reason — "nothing a *response* triggers
  starts a deadline" — and \[V2G2-485\] is a response starting one. The engines
  are symmetric because the standard is.
- **An error from `handle_input` now closes the session**, on both sides, before
  the error is returned: timers disarmed, input buffers dropped,
  `Event::Closed(Close::Fatal)` queued. A caller that logs and reads again — the
  ordinary shape of a server loop — used to be talking to a live engine.
- `pnc::iso2::build_signed_info` and `pnc::iso20::build_signed_info` return a
  `Result`: more than four signed elements is \[V2G2-909\] and is refused on
  the way out as well as on the way in.
- `sdp::Discovery` holds two unread events rather than one: the outcome, and the
  latest refusal or conflict. A refusal used to be displaced by the answer that
  followed it, which threw away the only sign a vehicle gets that something else
  on the segment is answering.

### Fixed

- **A fatal stream fault was reported and not acted on.** A framing error, a
  payload the negotiated grammar would not decode, or a peer pipelining past the
  frame ceiling returned an `Err` from `handle_input` and left the engine open:
  `is_closed()` false, every timer still armed, no `Event::Closed`, and the
  frames the peer had queued *behind* the fault still waiting to be decoded on
  the next call. The engine now closes itself first. This is the same shape as
  the finding that made refusal-handling non-configurable — a correctly detected
  fault an application is free to ignore is not enforcement — and the session
  fuzz target now asserts it against arbitrary bytes at arbitrary read
  boundaries.
- **A second `supportedAppProtocolReq` would have reset the ordering graph**,
  discarding the payment option, the energy transfer mode and the failure latch,
  so a peer with nothing left but `SessionStopReq` would have been back at the
  top of the flow. Not reachable — `Connection` remembers the negotiated
  generation, so payload type `0x8001` no longer decodes as the handshake — but
  the argument ran through another file, which is the state the null-session-id
  CVE was in. Refused locally now, as \[V2G2-536\] and \[V2G2-541\] require.
  `Evcc::start` refuses a second call for the same reason.
- **`max_pending_frames` was unreachable from the role drivers.** Three documents
  told a constrained target to lower it; only `Connection::with_limits` took it,
  and `Secc::new`/`Evcc::new` called `Connection::with_limit`.
- **The first usable SDP answer won silently**, and every later one was dropped
  without a word — including the real station's, when a spoofer answered first.
- **A signature could name more elements than \[V2G2-909\] allows.** The bound
  looked covered because `verify` compares the reference count against the
  element count the caller supplied — which makes it a property of the call site
  rather than of the profile. It is a clause of its own now, in both directions.
- **Three fields \[V2G2-771\] forbids were ignored rather than refused**:
  `SignedInfo/@Id`, `Reference/@Type` and `SignatureValue/@Id`. They are ordinary
  optional attributes the schema carries, so nothing refused them by accident.
  `HMACOutputLength` from the same list was already refused on the argument that
  a signature using a field the profile excludes is not a signature this profile
  describes; that argument applies unchanged.
- **The documented reason for accepting non-minimal EXI integers was wrong.**
  Three documents said signatures are computed over the bytes as received, so a
  re-encoding never has to match. ISO 15118-2 Annex J.4 says the opposite: the
  digest check de-references the signed element and *re-encodes* it as a
  fragment, and `SignedInfo` is canonicalised the same way. The leniency stands —
  canonical EXI requires the minimal form, so a peer that signs non-canonical
  bytes has produced a signature nothing reproduces — but its scope is now
  stated: interoperability on unsigned content, and nothing on signed content.
- The fallback response code in `Secc`'s unreachable "no negotiated generation"
  branches was `0`, which is `OK` in both schemas. An unreachable branch that
  fails open is one edit from a reachable one that says the request was fine.
- **An ISO 15118-20 peer could charge without ever authorizing.**
  `SessionStopReq` with `ChargingSession = ServiceRenegotiation` returns the flow
  to the phase from which `ServiceDiscoveryReq` is legal — which in -20 is the
  phase *after* authorization — and it was accepted from any established phase.
  From `SessionSetup` it was therefore not a shortcut but an authorization
  bypass: a session that never sent an `AuthorizationReq` reached
  `PowerDeliveryReq(Start)` with every request legal on the way. It is now
  accepted only once a service has been selected, which is also the only point
  at which the word means anything.
- **A vehicle could pause a session with the power still flowing.** A pause takes
  the transport connection down with it \[V2G2-739\], and §8.4.1 permits one only
  after `PowerDeliveryReq` with `ChargeProgress = Stop`. Accepted from the charge
  loop it ended the conversation with the contactors closed and the link at
  battery voltage. `Pause` is now refused in the phases where the cable is live —
  the charge loop, and in DC the cable check and pre-charge — in both
  generations. `Terminate` is unchanged and still legal from any established
  phase, because an abort is exactly the case where the vehicle cannot tidy up
  first.
- **The station's loop budgets were the vehicle's numbers, so they could never
  fire in time to say anything.** Table 109 and Table 111 give the SECC 55 s
  against the EVCC's 60 for the same `..._Ongoing` loop, and 38 against 40 for
  the DC isolation test, precisely so the station can answer `FAILED` while the
  vehicle is still listening \[V2G2-713\]. Armed with the vehicle's figure the
  station's timer only ever expired after the vehicle had abandoned the session.
  Budgets are now per role, and the expiry surfaces as `Event::Overdue` rather
  than dropping the socket.
- **A DC vehicle that stopped power delivery could not renegotiate.**
  \[V2G2-601\] makes `ChargeParameterDiscoveryReq` a legal next request after
  `PowerDeliveryRes` for `ChargeProgress = Stop`, alongside welding detection and
  the session stop, and \[V2G2-797\] allows the same out of the charge loop after
  a metering receipt. Both were refused with `FAILED_SequenceError`. Any return
  to parameter discovery from a charge already under way now counts as a
  renegotiation, so the way back up does not demand an isolation test on a cable
  that was never disconnected.
- **A peer with no credentials could keep a certificate pool busy indefinitely.**
  `CertificateInstallationReq` returned the flow to its own phase, leaving a
  second one legal — and each request restarts the sequence timer, so the loop
  had no end. \[V2G2-554\], \[V2G2-557\] and \[V2G2-558\] leave
  `PaymentDetailsReq` as the only legal next request either way, which is now
  what the graph says.
- **A station could assign the all-zero session id.** `SeccConfig::session_id`
  has no usable default — the crate has no RNG — and the placeholder it starts at
  is the one value \[V2G2-750\] forbids. Left unset it went on the wire, leaving
  the vehicle nothing to check later messages against. `Secc::respond` now
  refuses, on the side that can still fix it.
- **The session state was not `serde`-serialisable, and three documents said it
  was.** Pause and resume across a power cycle rests on storing a session
  snapshot. Every *field* of `Sequencer` derived `Serialize`/`Deserialize` — the
  phase, the transfer mode, the payment option, the service — and the two structs
  and `Flow` did not, so the gap was invisible from anywhere except a call that
  tried it. The test that pins it asserts the restored flow **decides** the same
  way, not merely that the fields round-trip.
- **Plug & Charge was permitted over a plaintext session.** ISO 15118-2 forbids
  it outright — \[V2G2-634\] to the station, \[V2G2-635\] to the vehicle, with
  \[V2G2-633\] leaving such a session external identification and nothing else —
  and the ordering graph had no way to know, so a contract selection was accepted
  and the certificate chain, the authorization signature and the EMAID would all
  have travelled in clear. The graph now refuses
  `PaymentServiceSelectionReq(Contract)` unless the caller has said the transport
  is secured. The default is the restrictive one.
- **A doc comment said a station "may never answer with less security" than
  requested.** \[V2G2-627\] says the opposite: a station without TLS *shall*
  answer a TLS request with "No transport layer security". The behaviour was
  right — the vehicle refuses it by default — but the stated reason was wrong in
  a way that would mislead anyone implementing the station side, which is now
  `Response::answering`. What `satisfies` reports is the choice \[V2G2-628\]
  gives the vehicle, not an accusation.
- **An unsupported V2GTP payload type ended the session, where \[V2G2-800\] says
  to ignore the message.** A manufacturer-specific frame — `0xA000..=0xFFFF`,
  which Table 10 reserves for exactly that — killed a charge, as did a reserved
  code and a payload type from a generation the session had not negotiated. All
  three arrive in a header that is otherwise intact, so the frame boundary is
  trustworthy and the frame is skippable; `Connection::next_message` now skips
  them and counts them in `ignored_frames()`. The security property is
  unchanged: a peer still cannot get a -20 message processed in a -2 session, it
  just cannot end the session by trying either. A payload type that *does*
  belong to the session and has no codec — `0x8001` under DIN SPEC 70121 — is
  still reported, because silently dropping it would look like a peer that had
  gone quiet.
- **`AttenProfile::groups` panicked on a group count larger than the array.**
  Both fields are public, as on every wire record in that module, and
  `Evse::observe` takes a caller-built profile — so a count above the 58 groups
  that exist reached a slice index. The codec refuses one in both directions, so
  the only way in was by hand or through `serde`, but on an ECU a panic is a
  reset. The accessor now clamps, which makes `mean_attenuation` total, and the
  SLAC fuzz target drives `observe` with an arbitrary count.
- **The session-id check compared against a configured default.** With an
  all-zero id configured, a request carrying all zeroes would compare equal and
  be admitted to an established session — the shape of CVE-2025-68140 in
  `EVerest`'s `EvseV2G`. It was unreachable here, but only via a three-step
  argument through `Secc::respond` and the outstanding-request gate. The check
  now refuses the all-zero id as its own clause, so the property is local.
- **A SLAC retry inherited the failed run's stations and measurements.**
  ISO 15118-3 gives the vehicle `C_EV_match_retry` attempts, and `Ev::start`
  carried the previous attempt's station list and best measurement into the next
  one — so a retry could address `CM_SLAC_MATCH.REQ` to a station that had not
  answered it. A retry now starts from nothing.
- `Encoder::restricted` / `Decoder::restricted` coded a value in *zero* bits
  rather than sixty-four for a range spanning the whole of `i64`, where the
  "+1 for the count of values" wrapped. No V2G schema has such a range — the
  widest is `12..=1024` — but the facets are data.

## [0.3.0] — 2026-09-01

Protocol identity gets a stable name, six defects are fixed — four of them things
an unauthenticated peer on the segment could exploit — and the ISO 15118-2
charging-profile rule is implemented.

### Added

- `Protocol::as_str` — a short stable name (`"din70121"`, `"iso15118-2"`,
  `"iso15118-20"`) for a charge-detail record, a log line or a database column,
  with `Display` and `FromStr` round-tripping it. `FromStr` also accepts a
  handshake namespace, and refuses a bare `"iso15118"` with an error that says
  which generation is missing (`ParseProtocolError::generation_omitted`).
- `Protocol::title` for what a person reads, `Protocol::ALL` and
  `Protocol::COUNT`.
- `Protocols` — an ordered, `Copy`, allocation-free, `const`-constructible set of
  generations. What an EVCC offers, what an SECC accepts, and what a piece of
  equipment implements. `Display`/`FromStr` as one comma-separated token, so a
  supported set can live in a configuration file.
- `session::Flow::supports` — whether this build has the message set for a
  generation.
- `session::iso2::schedule` — the ISO 15118-2 rule that a `ChargingProfile` must
  fit the `SAScheduleTuple` it names \[V2G2-224\], \[V2G2-225\], \[V2G2-479\],
  with `ProfileError::response_code` giving the code the standard prescribes.
  Comparison is in exact integer milliwatts and the unit is checked, not assumed.
- `session::Connection::next_frame` / `send_frame` — the crate's V2GTP framing
  and its bounds, with the decode left to the caller. The seam for a message set
  this crate does not have; see the DIN SPEC 70121 answer in the documentation.
- `SupportedAppProtocolReq::protocol_for_schema_id`.
- `sdp::Discovery::allow_off_link`, `sdp::Refusal`.
- `EvccError::NothingToOffer` and `SdpError::InvalidAddress`.
- `slac::matching::{MAX_STATIONS, MAX_PENDING_EVENTS, MAX_PENDING_FRAMES}`.

### Changed

**Breaking.**

- `SeccConfig::protocols` and `EvccConfig::protocols` are `Protocols`, not
  `&'static [Protocol]`. A supported set read from a configuration file no
  longer has to be leaked to get a `'static` lifetime.
- `Protocol`'s `serde` representation is the stable short name (`"iso15118-20"`)
  rather than the Rust variant name (`"Iso20"`), so serde, `Display` and a
  hand-written `match` all produce one spelling. The variant name no longer
  deserialises.
- `SupportedAppProtocolReq::advertising` and `negotiate` take
  `impl Into<Protocols>`.
- `sdp::Event::Refused` is a struct variant carrying a `Refusal` reason.
- `Protocol` moved to the `protocol` module; it is still re-exported at the crate
  root.

### Fixed

- **An SECC declined sessions it could have served.** Generations with no message
  set were filtered *after* negotiation, so a vehicle preferring DIN SPEC 70121
  with ISO 15118-2 as its fallback let DIN win on priority and then took the
  whole session down — when both sides had a generation in common in the same
  request. The narrowing now happens before negotiation.
- **An EVCC could map a schema id onto a protocol it never offered.** The
  charger's echoed id was indexed into the *configured* list rather than the
  advertised one. A vehicle no longer advertises what it cannot speak, and
  `Evcc::start` reports `NothingToOffer` when that leaves nothing.
- **One spoofed datagram ended SDP discovery.** Any well-formed answer was
  terminal, including a refused one, so anything on the segment could answer
  first with a TLS downgrade and the real station's answer was discarded. Only a
  usable answer is terminal now; a refusal is reported and the run carries on.
- **An SDP answer could redirect a vehicle off the link.** The address it names
  is where the vehicle opens its connection, and nothing checked it. A
  non-link-local address is now `Refusal::OffLink` by default —
  `Discovery::allow_off_link(true)` for a test rig on an ordinary LAN — and the
  codec refuses the unspecified address and multicast groups outright, as it
  always did port `0`.
- **A forged `CM_ATTEN_CHAR.IND` postponed the SLAC choice for ever.** Every
  accepted report re-armed the measurement window, and everything a forgery needs
  is broadcast in the clear during sounding. A report can now move the choice
  earlier and never later.
- **Three SLAC collections grew on an unauthenticated peer's say-so** — the
  station list (keyed by an Ethernet source MAC), both event queues and the
  outgoing frame queue. All bounded; terminal events are never dropped.
- Four `[V2G2-nnn]` citations named unrelated requirements — message-set support
  and data-link pausing rather than the rules they were attached to — and one
  named the `Failed_NoNegotiation` rule for a claim about priority. Corrected
  against the standard's text. Every timing constant was checked against
  Table 109 and Table 111 and matched.

## [0.2.0] — 2026-08-30

## [0.1.0] — 2026-08-30

Earlier releases predate this file.

[0.12.0]: https://github.com/hupe1980/iso15118/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/hupe1980/iso15118/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/hupe1980/iso15118/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/hupe1980/iso15118/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/hupe1980/iso15118/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/hupe1980/iso15118/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/hupe1980/iso15118/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/hupe1980/iso15118/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/hupe1980/iso15118/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/hupe1980/iso15118/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/hupe1980/iso15118/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hupe1980/iso15118/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hupe1980/iso15118/releases/tag/v0.1.0
