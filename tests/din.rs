//! DIN SPEC 70121: the message set behind `din`, and the properties its being
//! unauthenticated makes worth pinning — it is never on by default, and a DIN
//! payload decodes only in a session that negotiated DIN.

#![cfg(all(feature = "din", feature = "iso2"))]

use iso15118::app_protocol::SupportedAppProtocolReq;
use iso15118::din::{self, BodyChoice, Document};
use iso15118::exi::ExiDocument;
use iso15118::message::{Message, Outcome};
use iso15118::v2gtp::PayloadType;
use iso15118::{Protocol, Protocols};

fn message(choice: BodyChoice) -> Document {
    Document::V2GMessage(din::V2GMessage {
        header: din::MessageHeader {
            session_id: vec![0x11; 8],
            notification: None,
            signature: None,
        },
        body: din::Body { choice: Some(choice) },
    })
}

fn session_setup(evcc_id: Vec<u8>) -> Document {
    message(BodyChoice::SessionSetupReq(din::SessionSetupReq { evcc_id }))
}

/// DIN authenticates nothing, so it is something an integrator turns on, never
/// something a default build carries.
#[test]
fn din_is_not_a_default_feature() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("read Cargo.toml")
        .replace("\r\n", "\n");
    let default =
        manifest.lines().find(|l| l.starts_with("default = ")).expect("a default feature list");
    assert!(!default.contains("\"din\""), "{default}");
}

/// `0x8001` is the handshake, -2 or DIN, and only the negotiated protocol says
/// which: the same bytes are a DIN message under `Din70121` and nothing a -2
/// session accepts.
#[test]
fn a_din_payload_decodes_only_in_a_din_session() {
    let bytes = session_setup(vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01]).to_vec().unwrap();
    let din = Message::decode(Some(Protocol::Din70121), PayloadType::ExiEncodedV2gMessage, &bytes)
        .expect("a DIN session reads DIN");
    assert!(matches!(din, Message::Din(_)));
    assert_eq!(din.name(), "SessionSetupReq");
    assert_eq!(din.encode().unwrap(), (PayloadType::ExiEncodedV2gMessage, bytes.clone()));

    let iso2 = Message::decode(Some(Protocol::Iso2), PayloadType::ExiEncodedV2gMessage, &bytes);
    assert!(!matches!(iso2, Ok(Message::Din(_))), "{iso2:?}");
}

/// DIN is the oldest generation and the only one without TLS.
#[test]
fn din_ranks_below_both_iso_generations() {
    assert!(Protocol::Iso2 > Protocol::Din70121);
    assert!(Protocol::Iso20 > Protocol::Din70121);
    assert!(!Protocol::Din70121.requires_tls());
    let both = Protocols::new().with(Protocol::Din70121).with(Protocol::Iso2);
    assert_eq!(both.best(), Some(Protocol::Iso2));
}

/// The vehicle's priority picks among what the station supports, so the
/// station's own set is what keeps DIN out: a vehicle, or anyone rewriting its
/// unauthenticated handshake, that ranks DIN first still gets -2 from a station
/// that does not list DIN, and nothing from one that speaks only -2 when DIN is
/// all that is offered.
#[test]
fn a_station_without_din_never_agrees_to_it() {
    let din_first = SupportedAppProtocolReq::advertising([Protocol::Din70121, Protocol::Iso2]);
    let iso2_only = Protocols::new().with(Protocol::Iso2);
    assert_eq!(din_first.negotiate(iso2_only).map(|n| n.protocol), Some(Protocol::Iso2));

    let both = Protocols::new().with(Protocol::Iso2).with(Protocol::Din70121);
    assert_eq!(
        din_first.negotiate(both).map(|n| n.protocol),
        Some(Protocol::Din70121),
        "a station that lists DIN honours the vehicle's first choice"
    );

    let din_only = SupportedAppProtocolReq::advertising([Protocol::Din70121]);
    assert!(din_only.negotiate(iso2_only).is_none());
}

/// `EVCCID` is at most eight bytes: the encoder refuses a ninth rather than
/// writing what a decoder must refuse, and a frame cut short decodes to an
/// error, never to a panic.
#[test]
fn length_facets_hold_and_short_frames_are_errors() {
    assert!(session_setup(vec![0; 8]).to_vec().is_ok());
    assert!(session_setup(vec![0; 9]).to_vec().is_err());

    let bytes = session_setup(vec![0xAB; 8]).to_vec().unwrap();
    for len in 0..bytes.len() {
        assert!(Document::from_bytes(&bytes[..len]).is_err(), "{len} of {} bytes", bytes.len());
    }
}

/// Every DIN request has a refusal that encodes, and the session id carries
/// over — the same guarantee `Message::refusal` gives the other sets.
#[test]
fn every_din_request_has_a_refusal_that_encodes() {
    let failed = din::ResponseCode::FAILED as u8;
    for request in BodyChoice::requests() {
        let name = request.name();
        let request = Message::Din(Box::new(message(request)));
        let refusal = request.refusal(failed).unwrap_or_else(|| panic!("{name}: no refusal"));
        assert!(refusal.answers(name), "{name} → {}", refusal.name());
        assert_eq!(refusal.outcome(), Some(Outcome::Failed), "{name}");
        assert_eq!(refusal.session_id(), request.session_id(), "{name}");
        refusal.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// Every DIN body the crate can build, requests and their refusals, encoded:
/// the valid frames the property below corrupts.
fn frames() -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for request in BodyChoice::requests() {
        let refusal = request.refusal(din::ResponseCode::FAILED);
        frames.push(message(request).to_vec().unwrap());
        frames.extend(refusal.map(|r| message(r).to_vec().unwrap()));
    }
    frames
}

proptest::proptest! {
    /// A DIN peer is unauthenticated, so every byte it sends is the attacker's:
    /// a corrupted frame decodes to an error or to a document that re-encodes
    /// and decodes back to itself — never a panic, never a value the encoder
    /// would refuse.
    #[test]
    fn a_corrupted_frame_is_an_error_or_a_document_that_round_trips(
        pick in proptest::prelude::any::<proptest::sample::Index>(),
        at in proptest::prelude::any::<proptest::sample::Index>(),
        xor in 1u8..,
        cut in proptest::prelude::any::<bool>(),
    ) {
        let frames = frames();
        let mut bytes = frames[pick.index(frames.len())].clone();
        let at = at.index(bytes.len());
        if cut { bytes.truncate(at) } else { bytes[at] ^= xor }
        if let Ok(document) = Document::from_bytes(&bytes) {
            let again = document.to_vec().expect("a decoded document re-encodes");
            proptest::prop_assert_eq!(Document::from_bytes(&again).unwrap(), document);
        }
    }

    /// Bytes that never were a frame.
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
        if let Ok(document) = Document::from_bytes(&bytes) {
            let again = document.to_vec().expect("a decoded document re-encodes");
            proptest::prop_assert_eq!(Document::from_bytes(&again).unwrap(), document);
        }
    }
}
