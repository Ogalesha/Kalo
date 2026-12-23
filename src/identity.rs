//! Device identity and authenticated pairing.
//!
//! Kalo keeps one Ed25519 identity per installation. Pairing two devices uses
//! SPAKE2 over the shared encryption passphrase, so an eavesdropper who sees
//! the pairing objects cannot mount an offline guess or impersonate either
//! side. The four pairing objects are ordinary OPP pushes:
//!
//! 1. initiator → responder: `request` (SPAKE2 share + identity key)
//! 2. responder → initiator: `response` (SPAKE2 share + proof + identity key)
//! 3. initiator → responder: `confirm` (proof sent after the initiator confirms
//!    the displayed fingerprint)
//! 4. responder → initiator: `final` (proof sent after the responder confirms
//!    the same fingerprint)
//!
//! Both sides derive a short fingerprint from the pairing session and the two
//! identities. Nothing is pinned until the users compare the code and confirm
//! on both devices. Paired transfers then use [`crate::crypto`]'s KALOENC2
//! containers instead of the shared passphrase container.
//!
//! Pairing files are never saved as received files: the receiver recognizes
//! the `kalo-pair-*.kalopair` name, processes the object, and deletes it.

// macOS has no OPP receiver, so the pairing handshake and receiver-side
// helpers are unused there; sending still uses the identity types.
#![cfg_attr(target_os = "macos", allow(dead_code))]

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::MIN_PASSPHRASE_CHARS;
use crate::events::{Event, EventSink};
use crate::paths;
use crate::security;
use crate::settings;
use crate::trust::{TrustStore, normalize_key};

/// Magic inside every pairing object.
const PAIR_MAGIC: &str = "KALOPAIR2";
/// Pairing objects from older Kalo versions are rejected instead of silently
/// skipping the out-of-band fingerprint confirmation.
const LEGACY_PAIR_MAGIC: &str = "KALOPAIR1";
/// Pairing objects are small JSON documents; anything larger is hostile.
pub(crate) const MAX_PAIR_BYTES: u64 = 64 * 1024;
/// A pending pairing is abandoned after this long. The two OPP transfers that
/// carry the request and the response each have their own deadlines. The UI
/// uses the same value to stop showing a request that will never be answered.
pub const PAIRING_TIMEOUT: Duration = Duration::from_secs(3 * 60);
/// Incoming pairing requests bypass the file prompt, so a nearby device can
/// create pending state without user interaction. Bound that state: each
/// request is small, but an attacker must not be able to allocate an
/// unbounded map by spoofing many Bluetooth addresses.
const MAX_PENDING_PAIRINGS: usize = 32;
const MAX_NAME_BYTES: usize = 200;

/// Identify the pairing exchange without relying on a Bluetooth address: the
/// initiator's random nonce, the role, and the object kind are enough for
/// SPAKE2 to bind the transcript.
fn role_id(role: u8, nonce: &[u8; 16]) -> Vec<u8> {
    let mut id = Vec::with_capacity(20);
    id.extend_from_slice(b"KaloPair");
    id.push(role);
    id.extend_from_slice(nonce);
    id
}

fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u32).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .expect("32 bytes is a valid HKDF output length");
    out
}

fn hmac32(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(&(part.len() as u32).to_le_bytes());
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// A cleaned display name for the peer. Path separators are removed here and
/// again when the receiver chooses a folder; this copy is only for the UI and
/// trust store.
fn clean_name(name: &str) -> String {
    let name: String = crate::sanitize::strip_unsafe_text(name)
        .chars()
        .filter(|c| *c != '/' && *c != '\\')
        .collect();
    let mut name = name.trim().to_string();
    if name.len() > MAX_NAME_BYTES {
        let mut end = 0;
        for (index, character) in name.char_indices() {
            if index + character.len_utf8() > MAX_NAME_BYTES {
                break;
            }
            end = index + character.len_utf8();
        }
        name.truncate(end);
    }
    if name.is_empty() {
        "Kalo device".to_string()
    } else {
        name
    }
}

/// This installation's long-term pairing identity.
pub struct DeviceIdentity {
    signing: SigningKey,
    public: [u8; 32],
    name: String,
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("name", &self.name)
            .field("public_key", &hex::encode(self.public))
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredIdentity {
    secret: String,
    public: String,
}

impl DeviceIdentity {
    /// Load the identity, creating it on first use. A corrupt identity is an
    /// error: silently replacing it would break every existing pairing.
    pub fn load_or_create() -> Result<Self> {
        Self::load_from(&paths::identity_file())
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let stored: StoredIdentity =
                    serde_json::from_str(&raw).context("parse the device identity")?;
                let secret = decode_key32(&stored.secret).context("invalid identity secret")?;
                let expected = decode_key32(&stored.public).context("invalid identity key")?;
                let signing = SigningKey::from_bytes(&secret);
                let public = signing.verifying_key().to_bytes();
                ensure!(
                    public == expected,
                    "the stored identity public key does not match its secret"
                );
                Ok(Self {
                    signing,
                    public,
                    name: clean_name(&paths::device_name()),
                })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let secret = random_key32()?;
                let signing = SigningKey::from_bytes(&secret);
                let public = signing.verifying_key().to_bytes();
                let stored = StoredIdentity {
                    secret: hex::encode(secret),
                    public: hex::encode(public),
                };
                settings::write_json(path, &stored).context("save the device identity")?;
                Ok(Self {
                    signing,
                    public,
                    name: clean_name(&paths::device_name()),
                })
            }
            Err(error) => Err(error).context("read the device identity"),
        }
    }

    /// Public key bytes, safe to share.
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.public)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Clone of the signing key for the sender-side container encryptor.
    pub fn signing_key(&self) -> SigningKey {
        self.signing.clone()
    }

    fn sign(&self, bytes: &[u8]) -> [u8; 64] {
        self.signing.sign(bytes).to_bytes()
    }

    fn verify(public: &[u8; 32], bytes: &[u8], signature: &[u8; 64]) -> Result<()> {
        let key = VerifyingKey::from_bytes(public).context("invalid peer identity key")?;
        key.verify_strict(bytes, &Signature::from_bytes(signature))
            .map_err(|_| anyhow!("the pairing object signature is invalid"))
    }
}

fn decode_key32(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).context("key is not hexadecimal")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("key must be exactly 32 bytes"))
}

fn random_key32() -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|error| anyhow!("generate a random key: {error}"))?;
    Ok(key)
}

fn random_nonce() -> Result<[u8; 16]> {
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce)
        .map_err(|error| anyhow!("generate a random nonce: {error}"))?;
    Ok(nonce)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairWire {
    magic: String,
    kind: String,
    pake: String,
    identity: String,
    name: String,
    nonce: String,
    transcript: String,
    proof: String,
    sig: String,
}

/// The canonical bytes covered by a pairing signature. Length prefixes keep a
/// peer from moving bytes between fields.
fn signed_bytes(wire: &PairWire) -> Vec<u8> {
    let mut out = b"KaloPair signature v2".to_vec();
    for field in [
        wire.kind.as_bytes(),
        wire.pake.as_bytes(),
        wire.identity.as_bytes(),
        wire.name.as_bytes(),
        wire.nonce.as_bytes(),
        wire.transcript.as_bytes(),
        wire.proof.as_bytes(),
    ] {
        out.extend_from_slice(&(field.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

struct ParsedPair {
    wire: PairWire,
    pake: Vec<u8>,
    public: [u8; 32],
    nonce: [u8; 16],
    transcript: Option<[u8; 32]>,
    proof: Option<[u8; 32]>,
}

fn parse_pair(bytes: &[u8]) -> Result<ParsedPair> {
    ensure!(
        bytes.len() as u64 <= MAX_PAIR_BYTES,
        "the pairing object is too large"
    );
    let wire: PairWire = serde_json::from_slice(bytes).context("parse the pairing object")?;
    ensure!(
        wire.magic != LEGACY_PAIR_MAGIC,
        "this pairing object uses an older Kalo pairing version; update both devices and try again"
    );
    ensure!(wire.magic == PAIR_MAGIC, "not a Kalo pairing object");
    ensure!(
        matches!(
            wire.kind.as_str(),
            "request" | "response" | "confirm" | "final"
        ),
        "unknown pairing object kind"
    );
    let pake = hex::decode(&wire.pake).context("invalid pairing exchange value")?;
    ensure!(
        (1..=256).contains(&pake.len()),
        "invalid pairing exchange length"
    );
    let public = decode_key32(&wire.identity)?;
    let nonce: [u8; 16] = hex::decode(&wire.nonce)
        .context("invalid pairing nonce")?
        .try_into()
        .map_err(|_| anyhow!("invalid pairing nonce length"))?;
    let signature: [u8; 64] = hex::decode(&wire.sig)
        .context("invalid pairing signature")?
        .try_into()
        .map_err(|_| anyhow!("invalid pairing signature length"))?;
    let transcript = if wire.transcript.is_empty() {
        None
    } else {
        Some(
            hex::decode(&wire.transcript)
                .context("invalid pairing transcript")?
                .try_into()
                .map_err(|_| anyhow!("invalid pairing transcript length"))?,
        )
    };
    let proof = if wire.proof.is_empty() {
        None
    } else {
        Some(
            hex::decode(&wire.proof)
                .context("invalid pairing proof")?
                .try_into()
                .map_err(|_| anyhow!("invalid pairing proof length"))?,
        )
    };
    if wire.kind == "request" {
        ensure!(
            transcript.is_none() && proof.is_none(),
            "a pairing request cannot carry a transcript or proof"
        );
    } else {
        ensure!(
            transcript.is_some() && proof.is_some(),
            "the pairing reply is missing its proof"
        );
    }
    DeviceIdentity::verify(&public, &signed_bytes(&wire), &signature)?;
    Ok(ParsedPair {
        wire,
        pake,
        public,
        nonce,
        transcript,
        proof,
    })
}

fn serialize_wire(wire: &PairWire) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(wire).context("serialize the pairing object")?;
    ensure!(
        bytes.len() as u64 <= MAX_PAIR_BYTES,
        "the pairing object is too large"
    );
    Ok(bytes)
}

/// Chains and identity pinned after a successful pairing.
pub struct PairedPeer {
    pub public: [u8; 32],
    pub name: String,
    pub send_chain: [u8; 32],
    pub recv_chain: [u8; 32],
}

impl std::fmt::Debug for PairedPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairedPeer")
            .field("public", &hex::encode(self.public))
            .field("name", &self.name)
            .field("chains", &"<redacted>")
            .finish()
    }
}

/// Initiator half of an in-flight pairing.
pub struct InitiatorState {
    spake: Option<Spake2<Ed25519Group>>,
    request: Vec<u8>,
    request_hash: [u8; 32],
    nonce: [u8; 16],
}

/// Responder half of an in-flight pairing. The responder confirms its user
/// after the initiator's confirmation arrives, so no trust state is written
/// before both users compared the displayed fingerprint.
pub struct ResponderState {
    transcript_hash: [u8; 32],
    peer_public: [u8; 32],
    peer_name: String,
    session: Zeroizing<[u8; 32]>,
    peer_nonce: [u8; 16],
    responder_pake: Vec<u8>,
    fingerprint: [u8; 32],
    code: String,
    initiator_confirmed: bool,
    local_confirmed: bool,
}

/// Build the first pairing object and keep the SPAKE2 state.
pub fn start_pairing(
    identity: &DeviceIdentity,
    passphrase: &str,
) -> Result<(Vec<u8>, InitiatorState)> {
    ensure!(
        passphrase.chars().count() >= MIN_PASSPHRASE_CHARS,
        "set a shared passphrase of at least {MIN_PASSPHRASE_CHARS} characters before pairing"
    );
    let nonce = random_nonce()?;
    let (spake, share) = Spake2::<Ed25519Group>::start_a(
        &Password::new(passphrase.as_bytes()),
        &Identity::new(&role_id(b'A', &nonce)),
        &Identity::new(&role_id(b'B', &nonce)),
    );
    let request = PairWire {
        magic: PAIR_MAGIC.into(),
        kind: "request".into(),
        pake: hex::encode(&share),
        identity: identity.public_hex(),
        name: identity.name().to_string(),
        nonce: hex::encode(nonce),
        transcript: String::new(),
        proof: String::new(),
        sig: String::new(),
    };
    let signature = identity.sign(&signed_bytes(&request));
    let request = PairWire {
        sig: hex::encode(signature),
        ..request
    };
    let bytes = serialize_wire(&request)?;
    let request_hash = hash_parts(&[&bytes]);
    Ok((
        bytes.clone(),
        InitiatorState {
            spake: Some(spake),
            request: bytes,
            request_hash,
            nonce,
        },
    ))
}

/// Process a request, produce the response object and keep the responder
/// state until the initiator's confirmation arrives.
pub fn accept_request(
    identity: &DeviceIdentity,
    passphrase: &str,
    request: &[u8],
) -> Result<(Vec<u8>, ResponderState)> {
    ensure!(
        passphrase.chars().count() >= MIN_PASSPHRASE_CHARS,
        "set a shared passphrase of at least {MIN_PASSPHRASE_CHARS} characters before pairing"
    );
    let parsed = parse_pair(request)?;
    ensure!(parsed.wire.kind == "request", "expected a pairing request");
    ensure!(
        parsed.public != identity.public(),
        "a device cannot pair with itself"
    );
    let (spake, share) = Spake2::<Ed25519Group>::start_b(
        &Password::new(passphrase.as_bytes()),
        &Identity::new(&role_id(b'A', &parsed.nonce)),
        &Identity::new(&role_id(b'B', &parsed.nonce)),
    );
    let shared = spake
        .finish(&parsed.pake)
        .map_err(|_| anyhow!("pairing failed: the shared passphrase does not match"))?;
    let request_hash = hash_parts(&[request]);
    let response_key = hkdf32(&shared, &request_hash, b"Kalo pairing response proof v2");
    let proof = hmac32(
        &response_key,
        &[
            b"responder",
            &share,
            &identity.public(),
            identity.name().as_bytes(),
            &parsed.nonce,
        ],
    );
    let response = PairWire {
        magic: PAIR_MAGIC.into(),
        kind: "response".into(),
        pake: hex::encode(&share),
        identity: identity.public_hex(),
        name: identity.name().to_string(),
        nonce: hex::encode(parsed.nonce),
        transcript: hex::encode(request_hash),
        proof: hex::encode(proof),
        sig: String::new(),
    };
    let signature = identity.sign(&signed_bytes(&response));
    let response = PairWire {
        sig: hex::encode(signature),
        ..response
    };
    let response_bytes = serialize_wire(&response)?;
    let transcript_hash = hash_parts(&[request, &response_bytes]);
    let session = Zeroizing::new(hkdf32(
        &shared,
        &transcript_hash,
        b"Kalo pairing session v2",
    ));
    let (fingerprint, code) = pairing_fingerprint(
        &session[..],
        &transcript_hash,
        &parsed.public,
        &identity.public(),
    );
    Ok((
        response_bytes.clone(),
        ResponderState {
            transcript_hash,
            peer_public: parsed.public,
            peer_name: clean_name(&parsed.wire.name),
            session,
            peer_nonce: parsed.nonce,
            responder_pake: share,
            fingerprint,
            code,
            initiator_confirmed: false,
            local_confirmed: false,
        },
    ))
}

impl ResponderState {
    /// The short code both users compare before confirming.
    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn peer_name(&self) -> &str {
        &self.peer_name
    }

    pub fn initiator_confirmed(&self) -> bool {
        self.initiator_confirmed
    }

    /// Record the local user's confirmation after comparing the code.
    pub fn local_confirm(&mut self) {
        self.local_confirmed = true;
    }

    /// Verify the initiator's confirmation. Only a peer that derived the same
    /// SPAKE2 session and saw the same transcript can produce it.
    pub fn verify_initiator_confirm(&mut self, confirm: &[u8]) -> Result<()> {
        let parsed = parse_pair(confirm)?;
        ensure!(
            parsed.wire.kind == "confirm",
            "expected a pairing confirmation"
        );
        ensure!(
            parsed.transcript == Some(self.transcript_hash),
            "the pairing confirmation has the wrong transcript"
        );
        ensure!(
            parsed.public == self.peer_public,
            "the pairing confirmation comes from a different identity"
        );
        ensure!(
            parsed.wire.transcript == hex::encode(self.transcript_hash),
            "the pairing confirmation transcript is malformed"
        );
        ensure!(
            parsed.nonce == self.peer_nonce,
            "the pairing confirmation has the wrong session nonce"
        );
        let confirm_key = hkdf32(
            &self.session[..],
            &self.transcript_hash,
            b"Kalo pairing confirm v2",
        );
        let expected = hmac32(&confirm_key, &[b"initiator", &self.transcript_hash]);
        ensure!(
            parsed
                .proof
                .as_ref()
                .is_some_and(|proof| constant_time_eq(proof, &expected)),
            "the pairing confirmation proof is invalid"
        );
        self.initiator_confirmed = true;
        Ok(())
    }

    /// Build the final object once both users confirmed. Both sides pin the
    /// peer only after this proof has been verified.
    pub fn finish(self, identity: &DeviceIdentity) -> Result<(Vec<u8>, PairedPeer)> {
        ensure!(
            self.initiator_confirmed,
            "the initiator has not confirmed the pairing yet"
        );
        ensure!(
            self.local_confirmed,
            "the pairing code has not been confirmed on this device yet"
        );
        let final_key = hkdf32(
            &self.session[..],
            &self.transcript_hash,
            b"Kalo pairing final v2",
        );
        let proof = hmac32(
            &final_key,
            &[b"responder-final", &self.transcript_hash, &self.fingerprint],
        );
        let final_wire = PairWire {
            magic: PAIR_MAGIC.into(),
            kind: "final".into(),
            pake: hex::encode(&self.responder_pake),
            identity: identity.public_hex(),
            name: identity.name().to_string(),
            nonce: hex::encode(self.peer_nonce),
            transcript: hex::encode(self.transcript_hash),
            proof: hex::encode(proof),
            sig: String::new(),
        };
        let signature = identity.sign(&signed_bytes(&final_wire));
        let final_wire = PairWire {
            sig: hex::encode(signature),
            ..final_wire
        };
        let bytes = serialize_wire(&final_wire)?;
        let (a2b, b2a) = derive_chains(&self.session[..], &self.transcript_hash);
        Ok((
            bytes,
            PairedPeer {
                public: self.peer_public,
                name: self.peer_name,
                send_chain: b2a,
                recv_chain: a2b,
            },
        ))
    }
}

/// Initiator-side state after a valid response. The confirmation object is
/// ready but is only sent after the user compares the fingerprint.
pub struct InitiatorVerification {
    session: Zeroizing<[u8; 32]>,
    transcript_hash: [u8; 32],
    peer_public: [u8; 32],
    peer_name: String,
    nonce: [u8; 16],
    fingerprint: [u8; 32],
    code: String,
    confirm: Vec<u8>,
}

impl InitiatorVerification {
    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn peer_name(&self) -> &str {
        &self.peer_name
    }

    pub fn confirm_bytes(&self) -> &[u8] {
        &self.confirm
    }

    /// Verify the responder's final object after both users confirmed.
    pub fn finish(&self, final_bytes: &[u8]) -> Result<PairedPeer> {
        let parsed = parse_pair(final_bytes)?;
        ensure!(
            parsed.wire.kind == "final",
            "expected the responder's final confirmation"
        );
        ensure!(
            parsed.transcript == Some(self.transcript_hash),
            "the final confirmation has the wrong transcript"
        );
        ensure!(
            parsed.public == self.peer_public,
            "the final confirmation comes from a different identity"
        );
        ensure!(
            parsed.wire.transcript == hex::encode(self.transcript_hash),
            "the final confirmation transcript is malformed"
        );
        ensure!(
            parsed.nonce == self.nonce,
            "the final confirmation has the wrong session nonce"
        );
        let final_key = hkdf32(
            &self.session[..],
            &self.transcript_hash,
            b"Kalo pairing final v2",
        );
        let expected = hmac32(
            &final_key,
            &[b"responder-final", &self.transcript_hash, &self.fingerprint],
        );
        ensure!(
            parsed
                .proof
                .as_ref()
                .is_some_and(|proof| constant_time_eq(proof, &expected)),
            "the final confirmation proof is invalid"
        );
        let (a2b, b2a) = derive_chains(&self.session[..], &self.transcript_hash);
        Ok(PairedPeer {
            public: self.peer_public,
            name: self.peer_name.clone(),
            send_chain: a2b,
            recv_chain: b2a,
        })
    }
}

/// Bytes and display code derived from the SPAKE2 session, the signed
/// transcript, and both Ed25519 identities. A relay with substituted keys or
/// a different session produces a different code on the two devices.
fn pairing_fingerprint(
    session: &[u8],
    transcript_hash: &[u8; 32],
    initiator: &[u8; 32],
    responder: &[u8; 32],
) -> ([u8; 32], String) {
    let identity_binding = hash_parts(&[
        b"Kalo pairing identities v2",
        initiator,
        responder,
        transcript_hash,
    ]);
    let digest = hkdf32(session, transcript_hash, &identity_binding);
    let value = u64::from_be_bytes(digest[..8].try_into().expect("fixed slice")) % 100_000_000;
    let code = format!("{:04} {:04}", value / 10_000, value % 10_000);
    (digest, code)
}

fn derive_chains(session: &[u8], transcript_hash: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (
        hkdf32(session, transcript_hash, b"Kalo chain A to B v2"),
        hkdf32(session, transcript_hash, b"Kalo chain B to A v2"),
    )
}

/// One pending pairing, with the moment it was created.
struct Pending<T> {
    state: T,
    started: Instant,
}

/// Initiator side of a pending pairing. `Verifying` holds a ready
/// confirmation object that is sent only after the user compares the code;
/// `confirmed` then gates accepting the responder's final object.
enum OutgoingState {
    Requested(InitiatorState),
    Verifying {
        verification: InitiatorVerification,
        confirmed: bool,
    },
}

#[derive(Default)]
struct PendingSet {
    outgoing: HashMap<String, Pending<OutgoingState>>,
    incoming: HashMap<String, Pending<ResponderState>>,
}

/// What the receiver should do after processing a pairing object.
pub struct ControlOutcome {
    /// Response or confirmation object to send back, if any.
    pub reply: Option<Vec<u8>>,
    pub message: String,
}

/// The next protocol object to send after the user confirms the code.
pub struct PairingConfirmation {
    /// The confirmation object for the other device.
    pub reply: Vec<u8>,
    /// True for the responder's final object (the responder is now paired);
    /// false for the initiator's confirmation, which still awaits the final.
    pub final_reply: bool,
}

/// Shared pairing state used by the UI and both receivers. It owns the
/// pending handshakes and writes completed pairings into the trust store.
#[derive(Clone)]
pub struct PairingManager {
    identity: Arc<DeviceIdentity>,
    trust: TrustStore,
    events: EventSink,
    pending: Arc<Mutex<PendingSet>>,
}

impl std::fmt::Debug for PairingManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingManager")
            .field("identity", &self.identity)
            .field("pending", &"<redacted>")
            .finish()
    }
}

impl PairingManager {
    pub fn new(identity: DeviceIdentity, trust: TrustStore, events: EventSink) -> Self {
        Self {
            identity: Arc::new(identity),
            trust,
            events,
            pending: Arc::new(Mutex::new(PendingSet::default())),
        }
    }

    pub fn trust(&self) -> &TrustStore {
        &self.trust
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Start an outgoing pairing and return the request object bytes.
    pub fn begin(&self, peer: &str, passphrase: &str) -> Result<Vec<u8>> {
        let key = normalize_key(peer);
        if !crate::trust::is_stable_key(&key) {
            bail!("this device has no stable Bluetooth address, so it cannot be paired");
        }
        if self.trust.is_paired(&key) {
            bail!("this device is already paired; remove it from the trust list first");
        }
        let (request, state) = start_pairing(&self.identity, passphrase)?;
        let mut pending = self.pending.lock().expect("pairing lock");
        pending.cleanup();
        if pending.outgoing.contains_key(&key) {
            bail!(
                "a pairing request to this device is already in progress; \
                 wait for it to finish or expire"
            );
        }
        if pending.incoming.contains_key(&key) {
            bail!("the other device already started pairing; finish or cancel that first");
        }
        pending.outgoing.insert(
            key,
            Pending {
                state: OutgoingState::Requested(state),
                started: Instant::now(),
            },
        );
        Ok(request)
    }

    /// Confirm the displayed fingerprint for `peer`.
    ///
    /// The initiator receives its confirmation object to send to the other
    /// device. The responder, after the initiator's confirmation has arrived,
    /// finalizes the pairing and returns the final object to send back.
    pub fn confirm(&self, peer: &str) -> Result<PairingConfirmation> {
        let key = normalize_key(peer);
        let mut pending = self.pending.lock().expect("pairing lock");
        pending.cleanup();
        if let Some(entry) = pending.outgoing.get_mut(&key) {
            return match &mut entry.state {
                OutgoingState::Requested(_) => {
                    bail!("the other device has not answered the pairing request yet")
                }
                OutgoingState::Verifying {
                    verification,
                    confirmed,
                } => {
                    if *confirmed {
                        bail!(
                            "the pairing code was already confirmed; waiting for the other device"
                        );
                    }
                    *confirmed = true;
                    Ok(PairingConfirmation {
                        reply: verification.confirm_bytes().to_vec(),
                        final_reply: false,
                    })
                }
            };
        }
        let Some(entry) = pending.incoming.remove(&key) else {
            bail!("no pairing is waiting for confirmation");
        };
        ensure!(
            entry.state.initiator_confirmed(),
            "the other device has not confirmed the pairing code yet"
        );
        let mut state = entry.state;
        state.local_confirm();
        let (reply, paired) = state.finish(&self.identity)?;
        let name = paired.name.clone();
        self.pin(&key, &paired)?;
        let message = format!("Paired with {name}; files now use per-device encryption.");
        self.events.send(Event::Pairing {
            address: key,
            name,
            ok: true,
            message: message.clone(),
        });
        Ok(PairingConfirmation {
            reply,
            final_reply: true,
        })
    }
    /// Forget an in-flight pairing for `peer`.
    pub fn cancel(&self, peer: &str) {
        let key = normalize_key(peer);
        let mut pending = self.pending.lock().expect("pairing lock");
        pending.outgoing.remove(&key);
        pending.incoming.remove(&key);
    }

    /// Process one pairing object. The caller must delete the file even when
    /// this returns an error: control objects are never user files.
    pub fn handle_file(&self, peer: &str, path: &Path, passphrase: &str) -> Result<ControlOutcome> {
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspect pairing object {}", path.display()))?;
        ensure!(
            metadata.is_file() && metadata.len() <= MAX_PAIR_BYTES,
            "the pairing object is not a small regular file"
        );
        let bytes = std::fs::read(path)
            .with_context(|| format!("read pairing object {}", path.display()))?;
        self.handle_bytes(peer, &bytes, passphrase)
    }

    pub fn handle_bytes(
        &self,
        peer: &str,
        bytes: &[u8],
        passphrase: &str,
    ) -> Result<ControlOutcome> {
        let key = normalize_key(peer);
        if self.trust.is_paired(&key) {
            bail!("this device is already paired; remove it from the trust list first");
        }
        {
            // Expire abandoned handshakes before accepting a new object, so a
            // timed-out response or confirmation is never processed.
            let mut pending = self.pending.lock().expect("pairing lock");
            pending.cleanup();
        }
        let parsed = parse_pair(bytes)?;
        match parsed.wire.kind.as_str() {
            "request" => {
                {
                    let pending = self.pending.lock().expect("pairing lock");
                    if pending.outgoing.contains_key(&key) {
                        bail!("both devices started pairing at the same time; try again");
                    }
                    if pending.incoming.contains_key(&key) {
                        bail!(
                            "a pairing request from this device is already in progress; \
                             wait for it to finish or expire"
                        );
                    }
                    if pending.incoming.len() >= MAX_PENDING_PAIRINGS {
                        bail!("too many pairing requests are already in progress; try again later");
                    }
                }
                let (response, state) = accept_request(&self.identity, passphrase, bytes)?;
                {
                    let mut pending = self.pending.lock().expect("pairing lock");
                    // Re-check under the lock: a concurrent request may have
                    // inserted its state while this one was being built. Never
                    // let a second request replace an in-flight handshake.
                    if pending.incoming.contains_key(&key) {
                        bail!(
                            "a pairing request from this device is already in progress; \
                             wait for it to finish or expire"
                        );
                    }
                    if pending.incoming.len() >= MAX_PENDING_PAIRINGS {
                        bail!("too many pairing requests are already in progress; try again later");
                    }
                    pending.incoming.insert(
                        key.clone(),
                        Pending {
                            state,
                            started: Instant::now(),
                        },
                    );
                }
                let message = format!(
                    "Pairing request received from {}; waiting for its confirmation…",
                    clean_name(&parsed.wire.name)
                );
                self.events.send(Event::Log(message.clone()));
                Ok(ControlOutcome {
                    reply: Some(response),
                    message,
                })
            }
            "response" => {
                let entry = {
                    let mut pending = self.pending.lock().expect("pairing lock");
                    let Some(entry) = pending.outgoing.get(&key) else {
                        bail!("no outgoing pairing is waiting for this response");
                    };
                    if matches!(&entry.state, OutgoingState::Verifying { .. }) {
                        bail!(
                            "a pairing response was already received; compare the code and confirm"
                        );
                    }
                    pending
                        .outgoing
                        .remove(&key)
                        .expect("checked outgoing pairing state")
                };
                let started = entry.started;
                let state = match entry.state {
                    OutgoingState::Requested(state) => state,
                    OutgoingState::Verifying { .. } => {
                        bail!(
                            "a pairing response was already received; compare the code and confirm"
                        )
                    }
                };
                let verification = verify_response(&self.identity, state, bytes)?;
                let code = verification.code().to_string();
                let name = verification.peer_name().to_string();
                {
                    let mut pending = self.pending.lock().expect("pairing lock");
                    if pending.outgoing.contains_key(&key) {
                        bail!("a pairing response is already waiting for confirmation");
                    }
                    pending.outgoing.insert(
                        key.clone(),
                        Pending {
                            state: OutgoingState::Verifying {
                                verification,
                                confirmed: false,
                            },
                            started,
                        },
                    );
                }
                self.events.send(Event::PairingVerification {
                    address: key.clone(),
                    name: name.clone(),
                    code: code.clone(),
                });
                let message = format!(
                    "Pairing response from {name}. Compare code {code} on both devices, then confirm."
                );
                Ok(ControlOutcome {
                    reply: None,
                    message,
                })
            }
            "confirm" => {
                let mut pending = self.pending.lock().expect("pairing lock");
                let Some(entry) = pending.incoming.get_mut(&key) else {
                    bail!("no incoming pairing is waiting for this confirmation");
                };
                if entry.state.initiator_confirmed() {
                    let message = "Pairing confirmation was already received; compare the code and confirm on this device.".to_string();
                    return Ok(ControlOutcome {
                        reply: None,
                        message,
                    });
                }
                if let Err(error) = entry.state.verify_initiator_confirm(bytes) {
                    pending.incoming.remove(&key);
                    return Err(error);
                }
                let code = entry.state.code().to_string();
                let name = entry.state.peer_name().to_string();
                self.events.send(Event::PairingVerification {
                    address: key.clone(),
                    name: name.clone(),
                    code: code.clone(),
                });
                let message = format!(
                    "Initiator confirmed. Compare code {code} on both devices, then confirm."
                );
                Ok(ControlOutcome {
                    reply: None,
                    message,
                })
            }
            "final" => {
                let paired = {
                    let mut pending = self.pending.lock().expect("pairing lock");
                    let entry = pending
                        .outgoing
                        .get(&key)
                        .context("no outgoing pairing is waiting for this final confirmation")?;
                    let verification = match &entry.state {
                        OutgoingState::Requested(_) => {
                            bail!(
                                "a pairing final arrived before the pairing response was processed"
                            )
                        }
                        OutgoingState::Verifying {
                            verification,
                            confirmed,
                        } => {
                            ensure!(
                                *confirmed,
                                "the pairing code was not confirmed on this device yet"
                            );
                            verification
                        }
                    };
                    let paired = verification.finish(bytes)?;
                    pending.outgoing.remove(&key);
                    paired
                };
                let name = paired.name.clone();
                self.pin(&key, &paired)?;
                let message = format!("Paired with {name}; files now use per-device encryption.");
                self.events.send(Event::Pairing {
                    address: key.clone(),
                    name: name.clone(),
                    ok: true,
                    message: message.clone(),
                });
                Ok(ControlOutcome {
                    reply: None,
                    message,
                })
            }
            _ => bail!("unknown pairing object kind"),
        }
    }

    fn pin(&self, peer: &str, paired: &PairedPeer) -> Result<()> {
        ensure!(
            paired.public != self.identity.public(),
            "refusing a self-pairing"
        );
        ensure!(
            !self.trust.is_paired(peer),
            "the device was paired concurrently; remove it before pairing again"
        );
        self.trust.pin_peer(
            peer,
            &paired.name,
            paired.public,
            paired.send_chain,
            paired.recv_chain,
        )
    }
}

/// Validate the responder's response, derive the fingerprint, and prepare the
/// initiator's confirmation object. Nothing is pinned and the confirmation is
/// not returned to the transport until the user confirms the code.
fn verify_response(
    identity: &DeviceIdentity,
    mut state: InitiatorState,
    response: &[u8],
) -> Result<InitiatorVerification> {
    let spake = state
        .spake
        .take()
        .context("the pairing exchange was already finished")?;
    let parsed = parse_pair(response)?;
    ensure!(
        parsed.wire.kind == "response",
        "expected a pairing response"
    );
    ensure!(
        parsed.transcript == Some(state.request_hash),
        "the pairing response does not match this request"
    );
    ensure!(
        parsed.nonce == state.nonce,
        "the pairing response has the wrong session nonce"
    );
    ensure!(
        parsed.public != identity.public(),
        "the peer echoed this device's identity"
    );
    let shared = spake
        .finish(&parsed.pake)
        .map_err(|_| anyhow!("pairing failed: the shared passphrase does not match"))?;
    let response_key = hkdf32(
        &shared,
        &state.request_hash,
        b"Kalo pairing response proof v2",
    );
    let expected = hmac32(
        &response_key,
        &[
            b"responder",
            &parsed.pake,
            &parsed.public,
            parsed.wire.name.as_bytes(),
            &parsed.nonce,
        ],
    );
    ensure!(
        parsed
            .proof
            .as_ref()
            .is_some_and(|proof| constant_time_eq(proof, &expected)),
        "the pairing response proof is invalid"
    );

    let transcript_hash = hash_parts(&[&state.request, response]);
    let session = Zeroizing::new(hkdf32(
        &shared,
        &transcript_hash,
        b"Kalo pairing session v2",
    ));
    let (fingerprint, code) = pairing_fingerprint(
        &session[..],
        &transcript_hash,
        &identity.public(),
        &parsed.public,
    );
    let confirm_key = hkdf32(&session[..], &transcript_hash, b"Kalo pairing confirm v2");
    let proof = hmac32(&confirm_key, &[b"initiator", &transcript_hash]);
    let confirm = PairWire {
        magic: PAIR_MAGIC.into(),
        kind: "confirm".into(),
        pake: hex::encode(&parsed.pake),
        identity: identity.public_hex(),
        name: identity.name().to_string(),
        nonce: hex::encode(state.nonce),
        transcript: hex::encode(transcript_hash),
        proof: hex::encode(proof),
        sig: String::new(),
    };
    let signature = identity.sign(&signed_bytes(&confirm));
    let confirm = PairWire {
        sig: hex::encode(signature),
        ..confirm
    };
    let confirm = serialize_wire(&confirm)?;
    Ok(InitiatorVerification {
        session,
        transcript_hash,
        peer_public: parsed.public,
        peer_name: clean_name(&parsed.wire.name),
        nonce: state.nonce,
        fingerprint,
        code,
        confirm,
    })
}

impl PendingSet {
    fn cleanup(&mut self) {
        let now = Instant::now();
        self.outgoing
            .retain(|_, pending| now.duration_since(pending.started) < PAIRING_TIMEOUT);
        self.incoming
            .retain(|_, pending| now.duration_since(pending.started) < PAIRING_TIMEOUT);
    }
}

/// A private temporary file holding one pairing object. Dropping it removes
/// the object, so success and every error path clean up.
#[derive(Debug)]
pub struct PairingFile {
    path: PathBuf,
}

impl PairingFile {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= MAX_PAIR_BYTES,
            "the pairing object is too large"
        );
        let dir = paths::config_dir().join("pairing");
        security::create_private_dir(&dir)
            .with_context(|| format!("create pairing staging directory {}", dir.display()))?;
        let path = dir.join(format!("kalo-pair-{}.kalopair", Uuid::new_v4().simple()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .with_context(|| format!("create pairing object {}", path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("write pairing object {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("sync pairing object {}", path.display()))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PairingFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether an incoming object is named like a pairing protocol message. The
/// content is still parsed and signature-checked before it is trusted.
pub fn looks_like_pairing_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("kalo-pair-") && name.ends_with(".kalopair")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::TrustStore;

    const PASSPHRASE: &str = "a long shared pairing passphrase";

    fn identity(name: &str) -> DeviceIdentity {
        let secret = random_key32().unwrap();
        let signing = SigningKey::from_bytes(&secret);
        let public = signing.verifying_key().to_bytes();
        DeviceIdentity {
            signing,
            public,
            name: name.into(),
        }
    }

    fn complete_pairing_with_codes(
        alice: &DeviceIdentity,
        bob: &DeviceIdentity,
        passphrase: &str,
    ) -> (PairedPeer, PairedPeer, String, String) {
        let (request, alice_state) = start_pairing(alice, passphrase).unwrap();
        let (response, mut bob_state) = accept_request(bob, passphrase, &request).unwrap();
        let verification = verify_response(alice, alice_state, &response).unwrap();
        let alice_code = verification.code().to_string();
        let confirm = verification.confirm_bytes().to_vec();
        bob_state.verify_initiator_confirm(&confirm).unwrap();
        let bob_code = bob_state.code().to_string();
        bob_state.local_confirm();
        let (final_bytes, bob_paired) = bob_state.finish(bob).unwrap();
        let alice_paired = verification.finish(&final_bytes).unwrap();
        (alice_paired, bob_paired, alice_code, bob_code)
    }

    #[test]
    fn pairing_derives_matching_directional_chains() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let (a, b, alice_code, bob_code) = complete_pairing_with_codes(&alice, &bob, PASSPHRASE);
        assert_eq!(alice_code, bob_code);
        assert_eq!(alice_code.len(), 9);
        assert_eq!(alice_code.as_bytes()[4], b' ');
        assert!(
            alice_code
                .bytes()
                .enumerate()
                .all(|(index, byte)| index == 4 || byte.is_ascii_digit())
        );
        assert_eq!(a.public, bob.public());
        assert_eq!(b.public, alice.public());
        assert_eq!(a.name, "Bob");
        assert_eq!(b.name, "Alice");
        assert_eq!(a.send_chain, b.recv_chain);
        assert_eq!(a.recv_chain, b.send_chain);
        assert_ne!(a.send_chain, a.recv_chain);
    }

    /// Add the Ed25519 group order to the signature scalar. The result is
    /// congruent modulo L, so a verifier without the canonical-`S` check
    /// would still accept it.
    fn make_scalar_noncanonical(signature: &mut [u8; 64]) {
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut carry = 0u16;
        for (byte, add) in signature[32..].iter_mut().zip(L) {
            let sum = u16::from(*byte) + u16::from(add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "a valid S plus L fits in 32 bytes");
    }

    #[test]
    fn pairing_verification_rejects_weak_keys_and_malleable_signatures() {
        let alice = identity("Alice");
        let message = b"KaloPair signature v2 test";
        let valid = alice.sign(message);
        DeviceIdentity::verify(&alice.public(), message, &valid).unwrap();

        // The Edwards identity is a small-order point. With R = B and S = 1
        // the challenge term is multiplied by the identity, so a verifier
        // that skips the strict checks accepts this for any message.
        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        let mut forgery = [0u8; 64];
        forgery[0] = 0x58;
        forgery[1..32].fill(0x66);
        forgery[32] = 1;
        assert!(
            DeviceIdentity::verify(&weak_key, message, &forgery).is_err(),
            "a small-order identity key must be rejected"
        );

        // S + L is congruent modulo L but is not a canonical scalar.
        let mut malleable = valid;
        make_scalar_noncanonical(&mut malleable);
        assert!(
            DeviceIdentity::verify(&alice.public(), message, &malleable).is_err(),
            "a non-canonical S must be rejected"
        );
    }

    #[test]
    fn the_wrong_passphrase_never_derives_a_shared_key() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let (request, alice_state) = start_pairing(&alice, PASSPHRASE).unwrap();
        let (response, _) = accept_request(&bob, "a different long passphrase", &request).unwrap();
        let error = match verify_response(&alice, alice_state, &response) {
            Ok(_) => panic!("a response derived with another passphrase must be rejected"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("proof"));
    }

    #[test]
    fn tampered_objects_are_rejected() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let (request, _) = start_pairing(&alice, PASSPHRASE).unwrap();
        let mut wire: serde_json::Value = serde_json::from_slice(&request).unwrap();
        wire["name"] = "Mallory".into();
        let tampered = serde_json::to_vec(&wire).unwrap();
        assert!(accept_request(&bob, PASSPHRASE, &tampered).is_err());

        let (request, alice_state) = start_pairing(&alice, PASSPHRASE).unwrap();
        let (response, _) = accept_request(&bob, PASSPHRASE, &request).unwrap();
        let mut wire: serde_json::Value = serde_json::from_slice(&response).unwrap();
        wire["proof"] = "00".repeat(32).into();
        let tampered = serde_json::to_vec(&wire).unwrap();
        assert!(verify_response(&alice, alice_state, &tampered).is_err());
    }

    #[test]
    fn a_confirmation_from_another_exchange_is_rejected() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let (request, _) = start_pairing(&alice, PASSPHRASE).unwrap();
        let (_, mut first_bob_state) = accept_request(&bob, PASSPHRASE, &request).unwrap();

        let (other_request, other_alice) = start_pairing(&alice, PASSPHRASE).unwrap();
        let (other_response, _) = accept_request(&bob, PASSPHRASE, &other_request).unwrap();
        let other_verification = verify_response(&alice, other_alice, &other_response).unwrap();
        assert!(
            first_bob_state
                .verify_initiator_confirm(other_verification.confirm_bytes())
                .is_err()
        );
    }

    fn pairing_codes(rx: &mut tokio::sync::broadcast::Receiver<Event>) -> Vec<String> {
        let mut codes = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let Event::PairingVerification { code, .. } = event {
                codes.push(code);
            }
        }
        codes
    }

    #[test]
    fn manager_requires_both_confirmations_before_pinning() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let alice_trust = TrustStore::in_memory();
        let bob_trust = TrustStore::in_memory();
        let sink = EventSink::new(64);
        let mut rx = sink.subscribe();
        let alice_manager = PairingManager::new(alice, alice_trust.clone(), sink.clone());
        let bob_manager = PairingManager::new(bob, bob_trust.clone(), sink);

        let request = alice_manager.begin("AA:BB", PASSPHRASE).unwrap();
        let response = bob_manager
            .handle_bytes("AA:BB", &request, PASSPHRASE)
            .unwrap()
            .reply
            .unwrap();
        assert!(!bob_trust.is_paired("AA:BB"));
        assert!(pairing_codes(&mut rx).is_empty());

        let outcome = alice_manager
            .handle_bytes("AA:BB", &response, PASSPHRASE)
            .unwrap();
        assert!(
            outcome.reply.is_none(),
            "the response must wait for confirmation"
        );
        assert!(!alice_trust.is_paired("AA:BB"));
        let alice_codes = pairing_codes(&mut rx);
        assert_eq!(alice_codes.len(), 1);

        let alice_confirmation = alice_manager.confirm("AA:BB").unwrap();
        assert!(!alice_confirmation.final_reply);
        assert!(
            !alice_trust.is_paired("AA:BB"),
            "confirming locally does not pin"
        );
        assert!(
            alice_manager.confirm("AA:BB").is_err(),
            "a code cannot be confirmed twice"
        );

        let confirm_outcome = bob_manager
            .handle_bytes("AA:BB", &alice_confirmation.reply, PASSPHRASE)
            .unwrap();
        assert!(confirm_outcome.reply.is_none());
        assert!(!bob_trust.is_paired("AA:BB"));
        let bob_codes = pairing_codes(&mut rx);
        assert_eq!(bob_codes.len(), 1);
        assert_eq!(alice_codes[0], bob_codes[0]);

        let bob_confirmation = bob_manager.confirm("AA:BB").unwrap();
        assert!(bob_confirmation.final_reply);
        assert!(bob_trust.is_paired("AA:BB"));
        assert!(!alice_trust.is_paired("AA:BB"));

        let final_outcome = alice_manager
            .handle_bytes("AA:BB", &bob_confirmation.reply, PASSPHRASE)
            .unwrap();
        assert!(final_outcome.reply.is_none());
        assert!(alice_trust.is_paired("AA:BB"));
        assert_eq!(
            alice_trust.outgoing_chain("AA:BB").unwrap().key,
            bob_trust.incoming_chain("AA:BB").unwrap().key
        );
        assert_eq!(
            bob_trust.outgoing_chain("AA:BB").unwrap().key,
            alice_trust.incoming_chain("AA:BB").unwrap().key
        );
    }

    #[test]
    fn a_second_request_cannot_replace_an_in_flight_handshake() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let trust = TrustStore::in_memory();
        let manager = PairingManager::new(bob, trust, EventSink::new(32));

        let (request1, alice_state) = start_pairing(&alice, PASSPHRASE).unwrap();
        let response1 = manager
            .handle_bytes("AA:BB", &request1, PASSPHRASE)
            .unwrap()
            .reply
            .unwrap();

        let (request2, _) = start_pairing(&alice, PASSPHRASE).unwrap();
        let error = match manager.handle_bytes("AA:BB", &request2, PASSPHRASE) {
            Ok(_) => panic!("a second pairing request must not replace the first"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("already in progress"));

        // The first handshake is still intact and can be completed.
        let verification = verify_response(&alice, alice_state, &response1).unwrap();
        let confirm = verification.confirm_bytes().to_vec();
        let outcome = manager.handle_bytes("AA:BB", &confirm, PASSPHRASE).unwrap();
        assert!(outcome.reply.is_none());
        let confirmation = manager.confirm("AA:BB").unwrap();
        assert!(confirmation.final_reply);
        let _ = verification.finish(&confirmation.reply).unwrap();
    }

    #[test]
    fn a_second_outgoing_request_waits_for_the_first() {
        let alice = identity("Alice");
        let manager = PairingManager::new(alice, TrustStore::in_memory(), EventSink::new(32));

        manager.begin("AA:BB", PASSPHRASE).unwrap();
        let error = match manager.begin("AA:BB", PASSPHRASE) {
            Ok(_) => panic!("a second outgoing request must not replace the first"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("already in progress"));
    }

    #[test]
    fn pending_pairing_requests_are_bounded() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let manager = PairingManager::new(bob, TrustStore::in_memory(), EventSink::new(32));

        // Each spoofed address starts a request that never gets a
        // confirmation, so all states stay pending.
        for index in 0..MAX_PENDING_PAIRINGS {
            let (request, _) = start_pairing(&alice, PASSPHRASE).unwrap();
            manager
                .handle_bytes(&format!("AA:BB:{index:02X}"), &request, PASSPHRASE)
                .unwrap();
        }
        let (request, _) = start_pairing(&alice, PASSPHRASE).unwrap();
        let error = match manager.handle_bytes("AA:BB:FF", &request, PASSPHRASE) {
            Ok(_) => panic!("a full pending set must reject another request"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("too many pairing requests"));
    }

    #[test]
    fn a_duplicate_response_does_not_drop_the_pending_confirmation() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let alice_trust = TrustStore::in_memory();
        let bob_trust = TrustStore::in_memory();
        let sink = EventSink::new(32);
        let alice_manager = PairingManager::new(alice, alice_trust.clone(), sink.clone());
        let bob_manager = PairingManager::new(bob, bob_trust.clone(), sink);

        let request = alice_manager.begin("AA:BB", PASSPHRASE).unwrap();
        let response = bob_manager
            .handle_bytes("AA:BB", &request, PASSPHRASE)
            .unwrap()
            .reply
            .unwrap();
        alice_manager
            .handle_bytes("AA:BB", &response, PASSPHRASE)
            .unwrap();
        let error = match alice_manager.handle_bytes("AA:BB", &response, PASSPHRASE) {
            Ok(_) => panic!("a duplicate pairing response must be rejected"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("already received"));

        let confirmation = alice_manager.confirm("AA:BB").unwrap();
        assert!(!confirmation.final_reply);
        bob_manager
            .handle_bytes("AA:BB", &confirmation.reply, PASSPHRASE)
            .unwrap();
        let final_reply = bob_manager.confirm("AA:BB").unwrap();
        assert!(final_reply.final_reply);
        alice_manager
            .handle_bytes("AA:BB", &final_reply.reply, PASSPHRASE)
            .unwrap();
        assert!(alice_trust.is_paired("AA:BB"));
        assert!(bob_trust.is_paired("AA:BB"));
    }

    #[test]
    fn cancelling_before_confirmation_leaves_no_trust() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let alice_trust = TrustStore::in_memory();
        let bob_trust = TrustStore::in_memory();
        let sink = EventSink::new(32);
        let alice_manager = PairingManager::new(alice, alice_trust.clone(), sink.clone());
        let bob_manager = PairingManager::new(bob, bob_trust.clone(), sink);

        let request = alice_manager.begin("AA:BB", PASSPHRASE).unwrap();
        let response = bob_manager
            .handle_bytes("AA:BB", &request, PASSPHRASE)
            .unwrap()
            .reply
            .unwrap();
        alice_manager
            .handle_bytes("AA:BB", &response, PASSPHRASE)
            .unwrap();
        alice_manager.cancel("AA:BB");
        assert!(alice_manager.confirm("AA:BB").is_err());
        assert!(bob_manager.confirm("AA:BB").is_err());
        assert!(!alice_trust.is_pinned("AA:BB"));
        assert!(!bob_trust.is_pinned("AA:BB"));
    }

    #[test]
    fn a_stale_confirmation_is_rejected_after_cancellation() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let alice_trust = TrustStore::in_memory();
        let bob_trust = TrustStore::in_memory();
        let sink = EventSink::new(32);
        let alice_manager = PairingManager::new(alice, alice_trust.clone(), sink.clone());
        let bob_manager = PairingManager::new(bob, bob_trust.clone(), sink);

        let request = alice_manager.begin("AA:BB", PASSPHRASE).unwrap();
        let response = bob_manager
            .handle_bytes("AA:BB", &request, PASSPHRASE)
            .unwrap()
            .reply
            .unwrap();
        alice_manager
            .handle_bytes("AA:BB", &response, PASSPHRASE)
            .unwrap();
        let confirmation = alice_manager.confirm("AA:BB").unwrap();
        bob_manager
            .handle_bytes("AA:BB", &confirmation.reply, PASSPHRASE)
            .unwrap();
        bob_manager.cancel("AA:BB");
        assert!(bob_manager.confirm("AA:BB").is_err());
        assert!(
            bob_manager
                .handle_bytes("AA:BB", &confirmation.reply, PASSPHRASE)
                .is_err(),
            "a late confirmation must not revive a cancelled pairing"
        );
        assert!(!alice_trust.is_pinned("AA:BB"));
        assert!(!bob_trust.is_pinned("AA:BB"));
    }

    #[test]
    fn legacy_pairing_objects_are_rejected() {
        let alice = identity("Alice");
        let bob = identity("Bob");
        let (request, _) = start_pairing(&alice, PASSPHRASE).unwrap();
        let legacy = String::from_utf8(request)
            .unwrap()
            .replace(PAIR_MAGIC, LEGACY_PAIR_MAGIC);
        let error = match accept_request(&bob, PASSPHRASE, legacy.as_bytes()) {
            Ok(_) => panic!("a legacy pairing request must be rejected"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("older Kalo pairing version"),
            "{error:#}"
        );
    }

    #[test]
    fn fingerprint_code_is_deterministic_and_bound_to_identities() {
        let session = [1u8; 32];
        let transcript = [2u8; 32];
        let initiator = [3u8; 32];
        let responder = [4u8; 32];
        let (digest, code) = pairing_fingerprint(&session, &transcript, &initiator, &responder);
        let (again, same_code) = pairing_fingerprint(&session, &transcript, &initiator, &responder);
        assert_eq!(digest, again);
        assert_eq!(code, same_code);
        assert_eq!(code.len(), 9);
        assert_eq!(code.as_bytes()[4], b' ');
        assert!(
            code.bytes()
                .enumerate()
                .all(|(index, byte)| index == 4 || byte.is_ascii_digit())
        );
        let (changed_identity, _) =
            pairing_fingerprint(&session, &transcript, &[5u8; 32], &responder);
        assert_ne!(digest, changed_identity);
        let (changed_session, _) =
            pairing_fingerprint(&[9u8; 32], &transcript, &initiator, &responder);
        assert_ne!(digest, changed_session);
        let (changed_transcript, _) =
            pairing_fingerprint(&session, &[7u8; 32], &initiator, &responder);
        assert_ne!(digest, changed_transcript);
    }

    #[test]
    fn pairing_files_are_private_and_removed_on_drop() {
        let file = PairingFile::new(b"{}").unwrap();
        let path = file.path().to_path_buf();
        assert!(looks_like_pairing_name(
            path.file_name().unwrap().to_str().unwrap()
        ));
        assert!(path.exists());
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn pairing_names_are_recognized_case_insensitively() {
        assert!(looks_like_pairing_name("kalo-pair-1.kalopair"));
        assert!(looks_like_pairing_name("KALO-PAIR-X.KALOPAIR"));
        assert!(!looks_like_pairing_name("holiday.kalopair"));
        assert!(!looks_like_pairing_name("kalo-pair-1.txt"));
    }
}
