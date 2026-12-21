use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bazarish_auth::{
    Consumer, Error, NONCE_BYTES, SECRET_MIN_BYTES, Verifier, WINDOW_SECONDS, answer_nonce,
    answer_receipt, new_key, open_answer, seal_challenge, with_key,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::mem::discriminant;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    secret_hex: String,
    consumer: Consumer,
    now: i64,
    challenge: String,
    blob: String,
    fingerprint: String,
    blob_v1: String,
    mldsa44_public_key: String,
    refused: Vec<Refused>,
    sealing: Sealing,
}

#[derive(Deserialize)]
struct Refused {
    name: String,
    challenge: String,
    blob: String,
    error: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sealing {
    key: String,
    sealed_challenge: String,
    answer_body: String,
    keyed_link: String,
    receipt_body: String,
}

fn load() -> (Vector, Vec<u8>) {
    let raw = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/vectors.json"
    ))
    .unwrap();
    let vector: Vector = serde_json::from_slice(&raw).unwrap();
    let secret = (0..vector.secret_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&vector.secret_hex[i..i + 2], 16).unwrap())
        .collect();
    (vector, secret)
}

const CHALLENGE_PREFIX: &str = "bazarish://sign?c=";

fn rewrite(encoded: &str, edit: impl FnOnce(&mut Map<String, Value>)) -> String {
    STANDARD.encode(rewrite_raw(&STANDARD.decode(encoded).unwrap(), edit))
}

fn rewrite_challenge(challenge: &str, edit: impl FnOnce(&mut Map<String, Value>)) -> String {
    let raw = URL_SAFE_NO_PAD
        .decode(challenge.strip_prefix(CHALLENGE_PREFIX).unwrap())
        .unwrap();
    format!(
        "{CHALLENGE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(rewrite_raw(&raw, edit))
    )
}

fn rewrite_raw(raw: &[u8], edit: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
    let mut fields: Map<String, Value> = serde_json::from_slice(raw).unwrap();
    edit(&mut fields);
    serde_json::to_vec(&fields).unwrap()
}

#[test]
fn vector_verifies_once() {
    let (vector, secret) = load();
    let verifier = Verifier::new(&secret, &vector.consumer).unwrap();
    assert_eq!(
        verifier
            .verify(&vector.challenge, &vector.blob, vector.now)
            .unwrap(),
        vector.fingerprint
    );
    assert!(matches!(
        verifier.verify(&vector.challenge, &vector.blob, vector.now),
        Err(Error::AlreadyUsed)
    ));
}

#[test]
fn sha256_blob_refused() {
    let (vector, secret) = load();
    let refused = Verifier::new(&secret, &vector.consumer).unwrap().verify(
        &vector.challenge,
        &vector.blob_v1,
        vector.now,
    );
    assert!(matches!(refused, Err(Error::BadSignature)));
}

#[test]
fn refusals() {
    let (vector, secret) = load();
    let (challenge, blob, now) = (vector.challenge.as_str(), vector.blob.as_str(), vector.now);
    let mut reordered = vector.consumer.clone();
    reordered.place.reverse();
    let other_secret = [b"another".as_slice(), &secret].concat();
    let renonced = rewrite(blob, |fields| {
        fields.insert("n".into(), Value::from(STANDARD.encode([0u8; NONCE_BYTES])));
    });
    let with_pq_key = |key: &dyn Fn(&Map<String, Value>) -> Value| {
        rewrite(blob, |fields| {
            let keys = rewrite(fields["k"].as_str().unwrap(), |keys| {
                keys.insert("pq".into(), key(keys));
            });
            fields.insert("k".into(), Value::from(keys));
        })
    };
    let downgraded = with_pq_key(&|keys| keys["c"].clone());
    let weaker = with_pq_key(&|_| Value::from(vector.mldsa44_public_key.as_str()));
    let flipped = |field: &str| {
        rewrite(blob, |fields| {
            let mut signature = STANDARD.decode(fields[field].as_str().unwrap()).unwrap();
            signature[0] ^= 1;
            fields.insert(field.into(), Value::from(STANDARD.encode(signature)));
        })
    };
    let next_version = rewrite_challenge(challenge, |fields| {
        let version = fields["v"].as_i64().unwrap();
        fields.insert("v".into(), Value::from(version + 1));
    });
    let non_ascii_tag = rewrite_challenge(challenge, |fields| {
        fields.insert("tag".into(), Value::from("тег"));
    });
    let unlinked = STANDARD.encode(
        URL_SAFE_NO_PAD
            .decode(challenge.strip_prefix(CHALLENGE_PREFIX).unwrap())
            .unwrap(),
    );
    let padded = format!("{challenge}==");
    let fresh = || Verifier::new(&secret, &vector.consumer).unwrap();

    let cases = [
        (
            "expired",
            fresh().verify(challenge, blob, now + WINDOW_SECONDS + 1),
            Error::Expired,
        ),
        (
            "foreign consumer",
            Verifier::new(&secret, &reordered)
                .unwrap()
                .verify(challenge, blob, now),
            Error::ForeignConsumer,
        ),
        (
            "another secret",
            Verifier::new(&other_secret, &vector.consumer)
                .unwrap()
                .verify(challenge, blob, now),
            Error::UnknownChallenge,
        ),
        (
            "edited nonce",
            fresh().verify(challenge, &renonced, now),
            Error::BadSignature,
        ),
        (
            "classical signature flipped",
            fresh().verify(challenge, &flipped("c"), now),
            Error::BadSignature,
        ),
        (
            "pq signature flipped",
            fresh().verify(challenge, &flipped("p"), now),
            Error::BadSignature,
        ),
        (
            "next version",
            fresh().verify(&next_version, blob, now),
            Error::MalformedChallenge,
        ),
        (
            "non-ASCII tag",
            fresh().verify(&non_ascii_tag, blob, now),
            Error::UnknownChallenge,
        ),
        (
            "classical key in the pq slot",
            fresh().verify(challenge, &downgraded, now),
            Error::WrongKeyType,
        ),
        (
            "ML-DSA-44 key in the pq slot",
            fresh().verify(challenge, &weaker, now),
            Error::WrongKeyType,
        ),
        (
            "challenge pasted as the blob",
            fresh().verify(challenge, challenge, now),
            Error::MalformedBlob,
        ),
        (
            "not base64",
            fresh().verify("%%%", blob, now),
            Error::MalformedChallenge,
        ),
        (
            "not a link",
            fresh().verify(&unlinked, blob, now),
            Error::MalformedChallenge,
        ),
        (
            "padded",
            fresh().verify(&padded, blob, now),
            Error::MalformedChallenge,
        ),
    ];
    for (name, result, expected) in cases {
        match result {
            Err(error) => assert_eq!(
                discriminant(&error),
                discriminant(&expected),
                "{name}: {error}"
            ),
            Ok(fingerprint) => panic!("{name}: verified as {fingerprint}"),
        }
    }
}

#[test]
fn refused_vectors() {
    let (vector, secret) = load();
    assert!(!vector.refused.is_empty());
    for refused in &vector.refused {
        let expected = match refused.error.as_str() {
            "malformed_challenge" => Error::MalformedChallenge,
            "malformed_blob" => Error::MalformedBlob,
            other => panic!("{}: unknown refusal {other}", refused.name),
        };
        match Verifier::new(&secret, &vector.consumer).unwrap().verify(
            &refused.challenge,
            &refused.blob,
            vector.now,
        ) {
            Err(error) => assert_eq!(
                discriminant(&error),
                discriminant(&expected),
                "{}: {error}",
                refused.name
            ),
            Ok(fingerprint) => panic!("{}: verified as {fingerprint}", refused.name),
        }
    }
}

#[test]
fn bad_blob_does_not_burn_the_challenge() {
    let (vector, secret) = load();
    let verifier = Verifier::new(&secret, &vector.consumer).unwrap();
    assert!(matches!(
        verifier.verify(&vector.challenge, &vector.challenge, vector.now),
        Err(Error::MalformedBlob)
    ));
    assert_eq!(
        verifier
            .verify(&vector.challenge, &vector.blob, vector.now)
            .unwrap(),
        vector.fingerprint
    );
}

#[test]
fn issued_challenge_passes_up_to_the_blob() {
    let (vector, secret) = load();
    let verifier = Verifier::new(&secret, &vector.consumer).unwrap();
    let challenge = verifier.issue(vector.now).unwrap();
    assert!(matches!(
        verifier.verify(&challenge, "", vector.now),
        Err(Error::MalformedBlob)
    ));
}

#[test]
fn issue_with_callback() {
    let (vector, secret) = load();
    let verifier = Verifier::new(&secret, &vector.consumer).unwrap();
    let host = vector.consumer.place[1].strip_prefix("http://").unwrap();
    let callback = format!("http://{host}/login?step=2");
    let challenge = verifier.issue_with_callback(vector.now, &callback).unwrap();
    let raw = URL_SAFE_NO_PAD
        .decode(challenge.strip_prefix(CHALLENGE_PREFIX).unwrap())
        .unwrap();
    let fields: Map<String, Value> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(fields["callback"], Value::from(callback));
    assert!(matches!(
        verifier.verify(&challenge, "", vector.now),
        Err(Error::MalformedBlob)
    ));
    let elsewhere = format!("{}.b32.i2p", "c".repeat(52));
    let unlisted = verifier
        .issue_with_callback(vector.now, &format!("http://{elsewhere}/login"))
        .unwrap();
    assert!(matches!(
        verifier.verify(&unlisted, "", vector.now),
        Err(Error::MalformedBlob)
    ));
    let plain = verifier.issue(vector.now).unwrap();
    let forged = [
        rewrite_challenge(&challenge, |fields| {
            fields.insert(
                "callback".into(),
                format!("http://{elsewhere}/login?step=2").into(),
            );
        }),
        rewrite_challenge(&challenge, |fields| {
            fields.insert("callback".into(), format!("http://{host}/x").into());
        }),
        rewrite_challenge(&challenge, |fields| {
            fields.remove("callback");
        }),
        rewrite_challenge(&plain, |fields| {
            fields.insert("callback".into(), format!("http://{host}/login").into());
        }),
    ];
    for forged in forged {
        assert!(matches!(
            verifier.verify(&forged, "", vector.now),
            Err(Error::UnknownChallenge)
        ));
    }
    for refused in [
        format!("https://{host}/login"),
        format!("http://{host}:8080/login"),
        format!("http://{host}"),
        format!("http://{host}/a b"),
        format!("http://{host}/login#here"),
        format!("http://{host}/say\"hi\""),
        "http://panel.example/login".to_string(),
    ] {
        assert!(
            matches!(
                verifier.issue_with_callback(vector.now, &refused),
                Err(Error::InvalidCallback)
            ),
            "{refused}"
        );
    }
}

#[test]
fn constructor_refusals() {
    let (vector, secret) = load();
    let mut too_many = vector.consumer.clone();
    too_many.place = ["a", "b", "c", "d", "e"].map(String::from).to_vec();
    let mut newline = vector.consumer.clone();
    newline.name = "panel\nplace: https://elsewhere".into();
    assert!(matches!(
        Verifier::new(&secret[..SECRET_MIN_BYTES - 1], &vector.consumer),
        Err(Error::ShortSecret)
    ));
    assert!(matches!(
        Verifier::new(&secret, &too_many),
        Err(Error::InvalidConsumer)
    ));
    assert!(matches!(
        Verifier::new(&secret, &newline),
        Err(Error::InvalidConsumer)
    ));
}

#[test]
fn consumer_code_points() {
    let (vector, secret) = load();
    let named = |character: char| {
        let mut consumer = vector.consumer.clone();
        consumer.name = format!("panel{character}");
        consumer
    };
    let mut placed = vector.consumer.clone();
    placed.place[1] = "http://panel\u{2066}.b32.i2p".into();
    assert!(matches!(
        Verifier::new(&secret, &placed),
        Err(Error::InvalidConsumer)
    ));
    let refused = [
        '\u{85}', '\u{9f}', '\u{61c}', '\u{200e}', '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}',
        '\u{2066}', '\u{2069}',
    ];
    for character in refused {
        assert!(
            matches!(
                Verifier::new(&secret, &named(character)),
                Err(Error::InvalidConsumer)
            ),
            "{character:?}"
        );
    }
    let allowed = [
        '\u{200d}', '\u{200c}', '\u{a0}', '\u{2027}', '\u{202f}', '\u{2065}', '\u{206a}',
    ];
    for character in allowed {
        assert!(
            Verifier::new(&secret, &named(character)).is_ok(),
            "{character:?}"
        );
    }
}

#[test]
fn the_vector_answer_opens_and_verifies() {
    let (vector, secret) = load();
    let key = URL_SAFE_NO_PAD.decode(&vector.sealing.key).unwrap();
    let body = vector.sealing.answer_body.as_bytes();
    let nonce = answer_nonce(body).unwrap();
    let encoded = vector.challenge.strip_prefix("bazarish://sign?c=").unwrap();
    let envelope: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
    assert_eq!(envelope["nonce"], Value::String(nonce));
    let (challenge, blob) = open_answer(&key, body).unwrap();
    assert_eq!(
        (challenge.as_str(), blob.as_str()),
        (vector.challenge.as_str(), vector.blob.as_str())
    );
    let verifier = Verifier::new(&secret, &vector.consumer).unwrap();
    assert_eq!(
        verifier.verify(&challenge, &blob, vector.now).unwrap(),
        vector.fingerprint
    );
}

#[test]
fn a_wrong_answer_is_refused() {
    let (vector, _) = load();
    let key = URL_SAFE_NO_PAD.decode(&vector.sealing.key).unwrap();
    let body = vector.sealing.answer_body.as_bytes();
    let mut outer: Map<String, Value> = serde_json::from_slice(body).unwrap();
    outer.insert("nonce".into(), Value::String("0".repeat(32)));
    let renamed = serde_json::to_vec(&outer).unwrap();
    for (sealing, sent) in [
        (new_key().unwrap(), body.to_vec()),
        (key.clone(), renamed),
        (key.clone(), b"not json".to_vec()),
    ] {
        assert!(matches!(
            open_answer(&sealing, &sent),
            Err(Error::MalformedAnswer)
        ));
    }
    assert!(matches!(answer_nonce(b"{}"), Err(Error::MalformedAnswer)));
}

#[test]
fn a_sealed_challenge_and_a_keyed_link() {
    let (vector, _) = load();
    let key = URL_SAFE_NO_PAD.decode(&vector.sealing.key).unwrap();
    let vector_sealed = STANDARD.decode(&vector.sealing.sealed_challenge).unwrap();
    let sealed = seal_challenge(&key, &vector.challenge).unwrap();
    assert_eq!(sealed.len(), vector_sealed.len());
    assert_ne!(sealed, vector_sealed);
    assert_eq!(
        with_key(&vector.challenge, &key).unwrap(),
        vector.sealing.keyed_link
    );
    assert!(matches!(
        with_key(&vector.challenge, &key[..1]),
        Err(Error::KeySize)
    ));
}

#[test]
fn a_receipt_seals_the_answers_nonce() {
    let (vector, _) = load();
    let key = URL_SAFE_NO_PAD.decode(&vector.sealing.key).unwrap();
    let nonce = answer_nonce(vector.sealing.answer_body.as_bytes()).unwrap();
    let mut ctx = openssl::pkey_ctx::PkeyCtx::new_id(openssl::pkey::Id::HKDF).unwrap();
    ctx.derive_init().unwrap();
    ctx.set_hkdf_md(openssl::md::Md::sha256()).unwrap();
    ctx.set_hkdf_key(&key).unwrap();
    ctx.add_hkdf_info(b"bazarish sign-in receipt v1").unwrap();
    let mut sealing = [0u8; 32];
    ctx.derive(Some(&mut sealing)).unwrap();
    let made = answer_receipt(&key, vector.sealing.answer_body.as_bytes()).unwrap();
    for body in [made.as_str(), vector.sealing.receipt_body.as_str()] {
        let outer: Value = serde_json::from_str(body).unwrap();
        let sealed = STANDARD.decode(outer["receipt"].as_str().unwrap()).unwrap();
        let (iv, rest) = sealed.split_at(12);
        let (data, tag) = rest.split_at(rest.len() - 16);
        let opened = openssl::symm::decrypt_aead(
            openssl::symm::Cipher::chacha20_poly1305(),
            &sealing,
            Some(iv),
            &[],
            data,
            tag,
        )
        .unwrap();
        assert_eq!(String::from_utf8(opened).unwrap(), nonce);
    }
}
