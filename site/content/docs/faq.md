+++
title = "FAQ"
description = "Common questions about the iso15118 Rust crate — sans-I/O, coverage of ISO 15118, TLS, no_std, DIN/TS 70121, how it compares — and what it deliberately does not do."
weight = 130

[extra]
faq = [
  { q = "What is ISO 15118?", a = "The digital protocol between an electric vehicle and a charging station over the CCS cable: authentication, the charging schedule and the control loop. Part 2 (2014) is the first-generation application layer, part 20 (2022) the second, and part 3 brings up the powerline link. It is what makes Plug & Charge and bidirectional power transfer possible." },
  { q = "What does sans-I/O mean here?", a = "No type opens a socket, reads a clock or spawns a task. You call `handle_input(now, &bytes)`, `poll_event()`, `take_transmit()` and `poll_timeout()`; transport, clock, randomness and cryptography are yours. The same logic runs under Tokio and on a bare-metal controller, and a whole DC session runs as a unit test with time as a variable." },
  { q = "Which parts of ISO 15118 are implemented?", a = "ISO 15118-2:2014 (all 34 body messages); ISO 15118-20:2022 (`CommonMessages`, AC, DC, WPT, ACDP) with Amd 1:2026's `AC_DER_IEC` and `AC_DER_SAE` sets and the megawatt charging system on the DC flow; ISO 15118-3 (SLAC frames and matching for both roles); SECC discovery; V2GTP framing; the Plug & Charge signature profile and V2G PKI. DIN SPEC 70121's message set is behind the off-by-default `din` feature; its session engine is not included — see [Limitations](@/docs/faq.md#limitations)." },
  { q = "How do I record which generation a session spoke?", a = "`Protocol::as_str()` — `\"din70121\"`, `\"iso15118-2\"`, `\"iso15118-20\"`. `Display`, `FromStr` and `serde` use the same names, so a record written today parses tomorrow. `Protocols` is the set form, one comma-separated token. A bare `\"iso15118\"` does not parse: DATEX II's AFIR profile uses that literal for ISO 15118-20 and has none for -2." },
  { q = "What is the difference between `Protocol` and `Protocols`?", a = "`Protocol` is what one session negotiated. `Protocols` is an ordered set — what a vehicle offers, a station accepts, or a device implements. It is `Copy`, allocation-free and `const`-constructible." },
  { q = "Does it do TLS?", a = "No: a sans-I/O engine consumes bytes, so you bring `rustls` on a server or `embedded-tls` on a controller. What is protocol is enforced: `Protocol::Iso20.requires_tls()` is `true`, SDP refuses a security downgrade, and ISO 15118-2 Plug & Charge is refused on a session the caller has not marked as TLS." },
  { q = "Can I run it on a microcontroller?", a = "Yes. The core builds for `thumbv7em-none-eabihf` without `std`, checked in CI. You need an allocator — decoded EXI strings cannot borrow from the input. Set `max_payload_len` to what you can hold and enable only the message sets you speak; see [Embedded and `no_std`](@/docs/embedded.md)." },
  { q = "How is the EXI codec verified?", a = "Against other implementations, not itself. All 395 derived grammars are diffed against `exificient`, the EXI reference implementation, and all 166 message types are re-encoded byte for byte from its output, as documents and as signature fragments. 3760 messages from captured charging sessions — dSPACE hardware against Josev and RiseV2G, ISO 15118-20 over TLS 1.3 included — also re-encode byte for byte. See [Verification](@/docs/verification.md)." },
  { q = "Why does strict mode matter so much?", a = "ISO 15118 sends no EXI options document, and its default is `strict = false`. Non-strict grammars add second-level productions that cost no bits themselves but widen every first-level event code, so every element of every message is shifted if you get it wrong." },
  { q = "How does it compare to EVerest, Josev and OpenV2G?", a = "EVerest runs DIN, -2 and -20 on one C++ station stack with a generated C codec, coupled to its runtime. Josev is Python, readable and reference-quality, but not for a vehicle controller. OpenV2G is C, ISO 15118-2 and DIN only. This crate is one sans-I/O, `no_std` Rust codebase for both roles and both generations, with its wire format checked against third implementations and captured sessions." },
  { q = "Is Plug & Charge complete?", a = "Signatures (build, verify, the algorithm restrictions, the challenge and metering bindings), X.509 chain validation under Annex F and the Amd 1 rules, and the contract-key envelope are implemented. Revocation status is verified from the OCSP responses and CRLs you hand in; the OCSP request is built for you, sending it is yours. See [Certificates](@/docs/pki.md#revocation)." },
  { q = "Can it build an OCSP request, for OCPP's GetCertificateStatus or a station's stapled responses?", a = "Yes. `pki::CertId::of(cert, issuer, hash, backend)` or `CertId::new(hash, issuer_name_hash, issuer_key_hash, serial)` — the four values of OCPP's `OCSPRequestData` — then `to_request()` gives the RFC 6960 `OCSPRequest`, byte-identical to OpenSSL's. Sending it is yours; check the answer with `pki::validate`. See [Asking a responder](@/docs/pki.md#asking-a-responder)." },
  { q = "Does it stop relay attacks on Plug & Charge?", a = "No implementation can, as the standard stands: in both -2 and -20 the vehicle signs the station's challenge and nothing that names the station, so a relayed signature verifies at the station and at the back end ([arXiv 2512.15966](https://arxiv.org/abs/2512.15966)). The challenge check stops replay, not relay." },
  { q = "Has it run against another stack?", a = "Yes, live, in containers: Josev in both roles (-2 and -20, AC and DC), and EVerest's station as our vehicle's peer (-2 and -20 DC, TLS, Plug & Charge — EVerest verifies our signature). See [Verification](@/docs/verification.md#live-peers)." },
  { q = "Do I need the ISO schemas to build it?", a = "No. The generated message sets are committed. You need the schemas only to regenerate; `scripts/fetch-schemas.sh` downloads them, pinned by SHA-256." },
  { q = "Is it production ready?", a = "It is pre-1.0: the minor version is the breaking one. The message sets are generated from the official schemas and verified against third implementations, the session layer implements both generations' ordering rules, whole sessions run live against Josev in both roles and against EVerest's station, and there is no `unsafe`. Read the limitations below before deciding — transport, TLS and sending the OCSP request are yours." },
  { q = "What licence is it under?", a = "MIT or Apache-2.0, at your option. No part of the ISO standard is redistributed." },
]
+++

Short answers to common questions. Start with
[Getting started](@/docs/getting-started.md) or the
[architecture](@/docs/architecture.md) for depth.

## Limitations

What the crate does not do.

| | |
|---|---|
| **Fetching revocation status** | The OCSP request is built (`CertId::to_request`) and never sent; the responses and CRLs handed to `pki::validate` are verified. See [Certificates](@/docs/pki.md#asking-a-responder). |
| **Transport** | No TCP, TLS, UDP or raw sockets. The examples show the glue. |
| **DIN/TS 70121 session engine** | The message set is included (`din`); the ordering graph and timers are not — they come from the DIN text, not from -2 by analogy. `Connection` frames and decodes a DIN session, and your code sequences it. DIN is unauthenticated: no TLS, and `EVCCID` is replayable. |
| **Relay attacks** | Plug & Charge authenticates the contract, not the cable: in both -2 and -20 the vehicle signs the station's challenge and nothing else, so a live relay passes every check the protocol defines, the back end's included ([arXiv 2512.15966](https://arxiv.org/abs/2512.15966)). Checking the challenge stops replay, not relay. |
| **Real certificates for two profiles** | Hubject's public test PKI has real leaves only for OEM provisioning; `SeccCertificate` and `ContractCertificate` are tested on OpenSSL-minted chains, and every OCSP response and CRL is OpenSSL-minted. |
| **Driving a TPM** | For a vehicle with TPM 2.0 the crate builds and checks the duplication blob (`envelope::tpm`); calling `TPM2_Import` is yours. secp521r1 only: TCG defines no Curve448 key profile. |
| **PKI cases refused** | OCSP responders certified through a cross-certificate chain \[V2G20-1008\]; indirect, partitioned and delta CRLs. Each is refused by name, never accepted. The responder certificate's own status is not checked. |
| **MCS rules** | MCS runs the DC flow; Amd 1's no-fallback rule (configure the station for ISO 15118-20 only) and the data-link pause are the caller's. |
| **Conformance** | Not conformance-tested against the ISO test plans; verified against third implementations, captured sessions and live Josev and EVerest peers. |
| **Out of scope** | Writing cryptography (the optional backends bind `sha2`, `sha1`, `hmac`, `p256`, `p521`, `aes`, `cbc`, `cfb-mode`, `aes-gcm`, `ed448-goldilocks`, `x448`); control pilot, PWM and modem drivers; OCPP, EEBUS or OpenADR bridges; station hardware abstraction; the ISO 15118-8 WLAN layer; redistributing ISO material. |
