use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::RangeInclusive;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::md::Md;
use openssl::memcmp;
use openssl::pkey::Id;
use openssl::pkey::{KeyType, PKey, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rand::rand_bytes;
use openssl::sha::sha256;
use openssl::sign::{Signer, Verifier as SignatureVerifier};
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

const CHALLENGE_VERSION: i64 = 1;
pub const WINDOW_SECONDS: i64 = 300;
pub const NONCE_BYTES: usize = 16;
pub const SECRET_MIN_BYTES: usize = 32;
const NAME_MAX: usize = 96;
const PLACE_MAX: usize = 256;
const ROLE_MAX: usize = 48;
const PLACES_MAX: usize = 4;
// SignInWithKey.md, "The consumer".
const FORBIDDEN_CODE_POINTS: &[RangeInclusive<char>] = &[
    '\u{0000}'..='\u{001f}',
    '\u{007f}'..='\u{009f}',
    '\u{061c}'..='\u{061c}',
    '\u{200e}'..='\u{200f}',
    '\u{2028}'..='\u{202e}',
    '\u{2066}'..='\u{2069}',
];
const SIGNED_VERSION: &str = "v2";
const LOGIN_METHOD: &str = "BZ-LOGIN";
const LOGIN_PATH: &str = "/portal/login";
const CHALLENGE_PREFIX: &str = "bazarish://sign?c=";
const CALLBACK_MAX: usize = 256;
const CALLBACK_SCHEME: &str = "http://";
const B32_SUFFIX: &str = ".b32.i2p";
const B32_LABEL_CHARS: usize = 52;
const B33_LABEL_CHARS: usize = 56;
const CALLBACK_MARKS: &str = "-._~!$&'()*+,;=:@/?%";
const BASE32_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const BASE32_BITS: u32 = 5;
// SignInWithKey.md, "The key".
const KEY_BYTES: usize = 32;
const KEY_FIELD: &str = "&key=";
const AEAD_NONCE_BYTES: usize = 12;
const AEAD_TAG_BYTES: usize = 16;
const CHALLENGE_LABEL: &str = "bazarish sign-in challenge v1";
const ANSWER_LABEL: &str = "bazarish sign-in answer v1";
const RECEIPT_LABEL: &str = "bazarish sign-in receipt v1";
const BYTE_BITS: u32 = 8;
const NEGATIVE_SIGN: char = '-';

pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug)]
pub enum Error {
    ShortSecret,
    InvalidConsumer,
    InvalidCallback,
    MalformedChallenge,
    ForeignConsumer,
    Expired,
    UnknownChallenge,
    MalformedBlob,
    WrongKeyType,
    BadSignature,
    AlreadyUsed,
    MalformedAnswer,
    KeySize,
    Crypto(ErrorStack),
    Store(StoreError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::ShortSecret => f.write_str("the secret is shorter than 32 bytes"),
            Error::InvalidConsumer => f.write_str("the consumer breaks the protocol's limits"),
            Error::InvalidCallback => {
                f.write_str("the callback is not an http path on a .b32.i2p address")
            }
            Error::MalformedChallenge => f.write_str("this is not a login challenge"),
            Error::ForeignConsumer => f.write_str("the challenge names another consumer"),
            Error::Expired => f.write_str("expired"),
            Error::UnknownChallenge => f.write_str("the challenge was not issued here"),
            Error::MalformedBlob => f.write_str("this is not a login signature"),
            Error::WrongKeyType => f.write_str("a key of the wrong type"),
            Error::BadSignature => f.write_str("the signature does not verify"),
            Error::AlreadyUsed => f.write_str("the challenge has already been used"),
            Error::MalformedAnswer => f.write_str("this is not an answer sealed under this key"),
            Error::KeySize => f.write_str("a key is 32 bytes"),
            Error::Crypto(error) => error.fmt(f),
            Error::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<ErrorStack> for Error {
    fn from(error: ErrorStack) -> Self {
        Error::Crypto(error)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Consumer {
    pub name: String,
    pub place: Vec<String>,
    pub role: String,
}

impl Consumer {
    fn usable(&self) -> bool {
        usable_field(&self.name, NAME_MAX)
            && usable_field(&self.role, ROLE_MAX)
            && !self.place.is_empty()
            && self.place.len() <= PLACES_MAX
            && self
                .place
                .iter()
                .all(|place| usable_field(place, PLACE_MAX))
    }

    fn canonical(&self) -> String {
        serde_json::to_string(self).expect("a consumer always serializes")
    }
}

pub trait NonceStore {
    fn consume(&self, nonce: &str, now: i64, until: i64) -> Result<bool, StoreError>;
}

#[derive(Default)]
pub struct MemoryNonceStore {
    seen: Mutex<HashMap<String, i64>>,
}

impl NonceStore for MemoryNonceStore {
    fn consume(&self, nonce: &str, now: i64, until: i64) -> Result<bool, StoreError> {
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| "the nonce store is poisoned")?;
        seen.retain(|_, expires| *expires >= now);
        if seen.contains_key(nonce) {
            return Ok(false);
        }
        seen.insert(nonce.to_owned(), until);
        Ok(true)
    }
}

pub struct Verifier<S: NonceStore = MemoryNonceStore> {
    secret: Vec<u8>,
    canonical: String,
    store: S,
}

impl Verifier<MemoryNonceStore> {
    pub fn new(secret: &[u8], consumer: &Consumer) -> Result<Self, Error> {
        Self::with_store(secret, consumer, MemoryNonceStore::default())
    }
}

impl<S: NonceStore> Verifier<S> {
    pub fn with_store(secret: &[u8], consumer: &Consumer, store: S) -> Result<Self, Error> {
        if secret.len() < SECRET_MIN_BYTES {
            return Err(Error::ShortSecret);
        }
        if !consumer.usable() {
            return Err(Error::InvalidConsumer);
        }
        Ok(Verifier {
            secret: secret.to_vec(),
            canonical: consumer.canonical(),
            store,
        })
    }

    pub fn issue(&self, now: i64) -> Result<String, Error> {
        self.issue_to(now, None)
    }

    /// Names where the client may send the blob itself.
    pub fn issue_with_callback(&self, now: i64, callback: &str) -> Result<String, Error> {
        if !callback_usable(callback) {
            return Err(Error::InvalidCallback);
        }
        self.issue_to(now, Some(callback))
    }

    fn issue_to(&self, now: i64, callback: Option<&str>) -> Result<String, Error> {
        let mut raw = [0u8; NONCE_BYTES];
        rand_bytes(&mut raw)?;
        let nonce = hex(&raw);
        let head = callback.map_or(String::new(), |callback| {
            format!(r#""callback":"{callback}","#)
        });
        let challenge = format!(
            r#"{{{head}"consumer":{},"nonce":"{nonce}","tag":"{}","ts":{now},"v":{CHALLENGE_VERSION}}}"#,
            self.canonical,
            self.tag(&nonce, now, callback.unwrap_or_default())?
        );
        Ok(format!(
            "{CHALLENGE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(challenge)
        ))
    }

    pub fn verify(&self, challenge: &str, blob: &str, now: i64) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct Envelope {
            v: i64,
            nonce: String,
            ts: i64,
            consumer: Consumer,
            tag: String,
            #[serde(default)]
            callback: String,
        }
        let envelope: Envelope = decode_challenge(challenge).ok_or(Error::MalformedChallenge)?;
        if envelope.v != CHALLENGE_VERSION || !envelope.consumer.usable() {
            return Err(Error::MalformedChallenge);
        }
        if envelope.consumer.canonical() != self.canonical {
            return Err(Error::ForeignConsumer);
        }
        if !fresh(envelope.ts, now) {
            return Err(Error::Expired);
        }
        let expected = self.tag(&envelope.nonce, envelope.ts, &envelope.callback)?;
        if envelope.tag.len() != expected.len()
            || !memcmp::eq(envelope.tag.as_bytes(), expected.as_bytes())
        {
            return Err(Error::UnknownChallenge);
        }
        let fingerprint = verify_blob(blob, challenge, now)?;
        let unused = self
            .store
            .consume(&envelope.nonce, now, envelope.ts + WINDOW_SECONDS)
            .map_err(Error::Store)?;
        if !unused {
            return Err(Error::AlreadyUsed);
        }
        Ok(fingerprint)
    }

    fn tag(&self, nonce: &str, ts: i64, callback: &str) -> Result<String, Error> {
        let key = PKey::hmac(&self.secret)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
        signer.update(format!("{nonce}\n{ts}\n{}\n{callback}", self.canonical).as_bytes())?;
        Ok(hex(&signer.sign_to_vec()?))
    }
}

/// The key one challenge's exchanges over I2P are sealed under.
pub fn new_key() -> Result<Vec<u8>, Error> {
    let mut key = vec![0u8; KEY_BYTES];
    rand_bytes(&mut key)?;
    Ok(key)
}

/// Appends the key to a link that hands a challenge over I2P.
pub fn with_key(link: &str, key: &[u8]) -> Result<String, Error> {
    if key.len() != KEY_BYTES {
        return Err(Error::KeySize);
    }
    Ok(format!("{link}{KEY_FIELD}{}", URL_SAFE_NO_PAD.encode(key)))
}

/// The body of the answer to GET on an at= path.
pub fn seal_challenge(key: &[u8], challenge: &str) -> Result<Vec<u8>, Error> {
    seal(key, CHALLENGE_LABEL, challenge.as_bytes())
}

#[derive(Deserialize)]
struct SealedAnswer {
    nonce: String,
    sealed: String,
}

#[derive(Deserialize)]
struct Answer {
    challenge: String,
    blob: String,
}

#[derive(Deserialize)]
struct NonceOnly {
    nonce: String,
}

/// Names the challenge a callback's body answers, so the site can find its key.
pub fn answer_nonce(body: &[u8]) -> Result<String, Error> {
    Ok(answer_outer(body)?.nonce)
}

/// Opens a callback's body into (challenge, blob); pass them to `verify`.
pub fn answer_receipt(key: &[u8], body: &[u8]) -> Result<String, Error> {
    let sealed = seal(key, RECEIPT_LABEL, answer_nonce(body)?.as_bytes())?;
    Ok(serde_json::json!({ "receipt": STANDARD.encode(sealed) }).to_string())
}

pub fn open_answer(key: &[u8], body: &[u8]) -> Result<(String, String), Error> {
    let outer = answer_outer(body)?;
    let sealed = STANDARD
        .decode(&outer.sealed)
        .map_err(|_| Error::MalformedAnswer)?;
    let opened = open(key, ANSWER_LABEL, &sealed)?;
    let answer: Answer = serde_json::from_slice(&opened).map_err(|_| Error::MalformedAnswer)?;
    match decode_challenge::<NonceOnly>(&answer.challenge) {
        Some(envelope) if envelope.nonce == outer.nonce => Ok((answer.challenge, answer.blob)),
        _ => Err(Error::MalformedAnswer),
    }
}

fn answer_outer(body: &[u8]) -> Result<SealedAnswer, Error> {
    serde_json::from_slice(body).map_err(|_| Error::MalformedAnswer)
}

fn sealing_key(key: &[u8], label: &str) -> Result<Vec<u8>, Error> {
    if key.len() != KEY_BYTES {
        return Err(Error::KeySize);
    }
    let mut context = PkeyCtx::new_id(Id::HKDF)?;
    context.derive_init()?;
    context.set_hkdf_md(Md::sha256())?;
    context.set_hkdf_key(key)?;
    context.add_hkdf_info(label.as_bytes())?;
    let mut derived = vec![0u8; KEY_BYTES];
    context.derive(Some(&mut derived))?;
    Ok(derived)
}

fn seal(key: &[u8], label: &str, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut nonce = vec![0u8; AEAD_NONCE_BYTES];
    rand_bytes(&mut nonce)?;
    let mut tag = [0u8; AEAD_TAG_BYTES];
    let body = encrypt_aead(
        Cipher::chacha20_poly1305(),
        &sealing_key(key, label)?,
        Some(&nonce),
        &[],
        plaintext,
        &mut tag,
    )?;
    nonce.extend_from_slice(&body);
    nonce.extend_from_slice(&tag);
    Ok(nonce)
}

fn open(key: &[u8], label: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
    if message.len() < AEAD_NONCE_BYTES + AEAD_TAG_BYTES {
        return Err(Error::MalformedAnswer);
    }
    let (nonce, rest) = message.split_at(AEAD_NONCE_BYTES);
    let (body, tag) = rest.split_at(rest.len() - AEAD_TAG_BYTES);
    decrypt_aead(
        Cipher::chacha20_poly1305(),
        &sealing_key(key, label)?,
        Some(nonce),
        &[],
        body,
        tag,
    )
    .map_err(|_| Error::MalformedAnswer)
}

fn verify_blob(blob: &str, challenge: &str, now: i64) -> Result<String, Error> {
    #[derive(Deserialize)]
    struct Blob {
        k: String,
        t: String,
        n: String,
        c: String,
        p: String,
    }
    #[derive(Deserialize)]
    struct Keys {
        c: String,
        pq: String,
    }
    let fields: Blob = decode(blob).ok_or(Error::MalformedBlob)?;
    let keys: Keys = decode(&fields.k).ok_or(Error::MalformedBlob)?;
    if fields.n.is_empty() {
        return Err(Error::MalformedBlob);
    }
    let t = decimal(&fields.t).ok_or(Error::MalformedBlob)?;
    let classical_der = STANDARD.decode(&keys.c).map_err(|_| Error::MalformedBlob)?;
    let pq_der = STANDARD
        .decode(&keys.pq)
        .map_err(|_| Error::MalformedBlob)?;
    let classical_signature = STANDARD
        .decode(&fields.c)
        .map_err(|_| Error::MalformedBlob)?;
    let pq_signature = STANDARD
        .decode(&fields.p)
        .map_err(|_| Error::MalformedBlob)?;
    if !fresh(t, now) {
        return Err(Error::Expired);
    }
    let classical = exact_public_key(&classical_der)?;
    let pq = exact_public_key(&pq_der)?;
    if !classical.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) {
        return Err(Error::WrongKeyType);
    }
    let digest = hex(&key_digest(challenge.as_bytes())?);
    let signed = format!(
        "{SIGNED_VERSION}\n{t}\n{LOGIN_METHOD}\n{LOGIN_PATH}\n{digest}\n{}\n",
        fields.n
    );
    if !signature_holds(&classical, signed.as_bytes(), &classical_signature)?
        || !signature_holds(&pq, signed.as_bytes(), &pq_signature)?
    {
        return Err(Error::BadSignature);
    }
    Ok(base32(&key_digest(&[classical_der, pq_der].concat())?))
}

fn exact_public_key(der: &[u8]) -> Result<PKey<Public>, Error> {
    let key = PKey::public_key_from_der(der).map_err(|_| Error::MalformedBlob)?;
    if key.public_key_to_der()? != der {
        return Err(Error::MalformedBlob);
    }
    Ok(key)
}

fn decimal(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(NEGATIVE_SIGN).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn key_digest(data: &[u8]) -> Result<[u8; 32], Error> {
    let keccak = hash(MessageDigest::sha3_256(), data)?;
    let mut digest = sha256(data);
    for (byte, other) in digest.iter_mut().zip(keccak.iter()) {
        *byte ^= other;
    }
    Ok(digest)
}

fn signature_holds(key: &PKey<Public>, signed: &[u8], signature: &[u8]) -> Result<bool, Error> {
    let mut verifier = SignatureVerifier::new_without_digest(key)?;
    Ok(matches!(
        verifier.verify_oneshot(signature, signed),
        Ok(true)
    ))
}

fn usable_field(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && !value.chars().any(|character| {
            FORBIDDEN_CODE_POINTS
                .iter()
                .any(|forbidden| forbidden.contains(&character))
        })
}

fn callback_usable(callback: &str) -> bool {
    let Some(rest) = callback.strip_prefix(CALLBACK_SCHEME) else {
        return false;
    };
    let Some((host, path)) = rest.split_once('/') else {
        return false;
    };
    callback.len() <= CALLBACK_MAX
        && is_b32_host(host)
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || CALLBACK_MARKS.contains(c))
}

fn is_b32_host(host: &str) -> bool {
    host.strip_suffix(B32_SUFFIX).is_some_and(|label| {
        (label.len() == B32_LABEL_CHARS || label.len() == B33_LABEL_CHARS)
            && label.bytes().all(|c| BASE32_ALPHABET.contains(&c))
    })
}

fn decode_challenge<T: for<'de> Deserialize<'de>>(challenge: &str) -> Option<T> {
    let encoded = challenge.strip_prefix(CHALLENGE_PREFIX)?;
    if encoded.is_empty()
        || !encoded
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    parse_unique(&raw)
}

fn decode<T: for<'de> Deserialize<'de>>(encoded: &str) -> Option<T> {
    let raw = STANDARD.decode(encoded).ok()?;
    parse_unique(&raw)
}

fn parse_unique<T: for<'de> Deserialize<'de>>(raw: &[u8]) -> Option<T> {
    serde_json::from_slice::<UniqueKeys>(raw).ok()?;
    serde_json::from_slice(raw).ok()
}

struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeysVisitor)
    }
}

struct UniqueKeysVisitor;

impl<'de> Visitor<'de> for UniqueKeysVisitor {
    type Value = UniqueKeys;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON whose objects name each key once")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_unit<E: de::Error>(self) -> Result<UniqueKeys, E> {
        Ok(UniqueKeys)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<UniqueKeys, A::Error> {
        while items.next_element::<UniqueKeys>()?.is_some() {}
        Ok(UniqueKeys)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<UniqueKeys, A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = members.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("a JSON object names a key twice"));
            }
            members.next_value::<UniqueKeys>()?;
        }
        Ok(UniqueKeys)
    }
}

fn fresh(ts: i64, now: i64) -> bool {
    ts >= now - WINDOW_SECONDS && ts <= now + WINDOW_SECONDS
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn base32(bytes: &[u8]) -> String {
    let mask = (1u32 << BASE32_BITS) - 1;
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in bytes {
        buffer = (buffer << BYTE_BITS) | u32::from(byte);
        bits += BYTE_BITS;
        while bits >= BASE32_BITS {
            bits -= BASE32_BITS;
            out.push(char::from(
                BASE32_ALPHABET[((buffer >> bits) & mask) as usize],
            ));
        }
        buffer &= (1u32 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            BASE32_ALPHABET[((buffer << (BASE32_BITS - bits)) & mask) as usize],
        ));
    }
    out
}
