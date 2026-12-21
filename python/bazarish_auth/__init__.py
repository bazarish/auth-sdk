import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Sequence

from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import load_der_public_key

__all__ = [
    "Consumer",
    "LoginError",
    "MemoryNonceStore",
    "Verifier",
    "answer_nonce",
    "answer_receipt",
    "new_key",
    "open_answer",
    "seal_challenge",
    "with_key",
]

CHALLENGE_VERSION = 1
WINDOW_SECONDS = 300
NONCE_BYTES = 16
SECRET_MIN_BYTES = 32
NAME_MAX = 96
PLACE_MAX = 256
ROLE_MAX = 48
PLACES_MAX = 4
# SignInWithKey.md, "The consumer".
FORBIDDEN_CODE_POINTS = (
    (0x0000, 0x001F),
    (0x007F, 0x009F),
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x2028, 0x202E),
    (0x2066, 0x2069),
)
SIGNED_VERSION = "v2"
LOGIN_METHOD = "BZ-LOGIN"
LOGIN_PATH = "/portal/login"
CHALLENGE_PREFIX = "bazarish://sign?c="
CALLBACK_MAX = 256
CALLBACK_SCHEME = "http://"
B32_SUFFIX = ".b32.i2p"
B32_LABEL_CHARS = 52
B33_LABEL_CHARS = 56
BASE32_LABEL_ALPHABET = frozenset("abcdefghijklmnopqrstuvwxyz234567")
CALLBACK_PATH_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@/?%"
)
# SignInWithKey.md, "The key".
KEY_BYTES = 32
KEY_FIELD = "&key="
AEAD_NONCE_BYTES = 12
CHALLENGE_LABEL = b"bazarish sign-in challenge v1"
ANSWER_LABEL = b"bazarish sign-in answer v1"
RECEIPT_LABEL = b"bazarish sign-in receipt v1"
DECIMAL = re.compile(r"-?[0-9]+")
INT64_BITS = 63
INT64_MIN = -(1 << INT64_BITS)
INT64_MAX = (1 << INT64_BITS) - 1
BASE64URL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


class LoginError(Exception):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class Consumer:
    name: str
    place: Sequence[str]
    role: str

    def _usable(self):
        return (
            _usable_field(self.name, NAME_MAX)
            and _usable_field(self.role, ROLE_MAX)
            and isinstance(self.place, (list, tuple))
            and 0 < len(self.place) <= PLACES_MAX
            and all(_usable_field(place, PLACE_MAX) for place in self.place)
        )

    def _canonical(self):
        return _compact({"name": self.name, "place": list(self.place), "role": self.role})


class MemoryNonceStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._seen = {}

    def consume(self, nonce, now, until):
        with self._lock:
            self._seen = {seen: expires for seen, expires in self._seen.items() if expires >= now}
            if nonce in self._seen:
                return False
            self._seen[nonce] = until
            return True


class Verifier:
    def __init__(self, secret, consumer, store=None):
        if len(secret) < SECRET_MIN_BYTES:
            raise LoginError("short_secret", "the secret is shorter than 32 bytes")
        if not consumer._usable():
            raise LoginError("invalid_consumer", "the consumer breaks the protocol's limits")
        self._secret = bytes(secret)
        self._canonical = consumer._canonical()
        self._store = store if store is not None else MemoryNonceStore()

    def issue(self, now=None, callback=None):
        """A callback names where the client may send the blob itself."""
        if callback is not None and not _callback_usable(callback):
            raise LoginError("invalid_callback", "the callback is not an http path on a .b32.i2p address")
        now = int(time.time() if now is None else now)
        nonce = os.urandom(NONCE_BYTES).hex()
        challenge = {
            "consumer": json.loads(self._canonical),
            "nonce": nonce,
            "tag": self._tag(nonce, now, callback or ""),
            "ts": now,
            "v": CHALLENGE_VERSION,
        }
        if callback is not None:
            challenge["callback"] = callback
        encoded = base64.urlsafe_b64encode(_compact(challenge).encode()).decode().rstrip("=")
        return CHALLENGE_PREFIX + encoded

    def verify(self, challenge, blob, now=None):
        now = int(time.time() if now is None else now)
        envelope = _decode_challenge(challenge)
        consumer = _consumer_of(envelope)
        callback = envelope.get("callback", "") if isinstance(envelope, dict) else None
        if (
            consumer is None
            or not _is_int(envelope.get("ts"))
            or not isinstance(envelope.get("nonce"), str)
            or not isinstance(callback, str)
        ):
            raise LoginError("malformed_challenge", "this is not a login challenge")
        if consumer._canonical() != self._canonical:
            raise LoginError("foreign_consumer", "the challenge names another consumer")
        if not _fresh(envelope["ts"], now):
            raise LoginError("expired", "the challenge has expired")
        tag = envelope.get("tag")
        if not isinstance(tag, str) or not hmac.compare_digest(tag.encode(), self._tag(envelope["nonce"], envelope["ts"], callback).encode()):
            raise LoginError("unknown_challenge", "the challenge was not issued here")
        fingerprint = _verify_blob(blob, challenge, now)
        if not self._store.consume(envelope["nonce"], now, envelope["ts"] + WINDOW_SECONDS):
            raise LoginError("already_used", "the challenge has already been used")
        return fingerprint

    def _tag(self, nonce, ts, callback):
        message = f"{nonce}\n{ts}\n{self._canonical}\n{callback}".encode()
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()


def _verify_blob(blob, challenge, now):
    malformed = LoginError("malformed_blob", "this is not a login signature")
    fields = _decode(blob)
    if (
        not isinstance(fields, dict)
        or not all(isinstance(fields.get(name), str) for name in "ktncp")
        or not fields["n"]
        or DECIMAL.fullmatch(fields["t"]) is None
    ):
        raise malformed
    try:
        t = int(fields["t"])
        keys = _loads(base64.b64decode(fields["k"], validate=True))
        classical_der = base64.b64decode(keys["c"], validate=True)
        pq_der = base64.b64decode(keys["pq"], validate=True)
        classical_signature = base64.b64decode(fields["c"], validate=True)
        pq_signature = base64.b64decode(fields["p"], validate=True)
        classical = load_der_public_key(classical_der)
        pq = load_der_public_key(pq_der)
    except (ValueError, TypeError, KeyError, RecursionError, UnsupportedAlgorithm):
        raise malformed from None
    if not INT64_MIN <= t <= INT64_MAX:
        raise malformed
    if not _fresh(t, now):
        raise LoginError("expired", "the signature has expired")
    if not isinstance(classical, Ed25519PublicKey) or not isinstance(pq, MLDSA65PublicKey):
        raise LoginError("wrong_key_type", "a key of the wrong type")
    digest = _key_digest(challenge.encode()).hex()
    signed = f"{SIGNED_VERSION}\n{t}\n{LOGIN_METHOD}\n{LOGIN_PATH}\n{digest}\n{fields['n']}\n".encode()
    try:
        classical.verify(classical_signature, signed)
        pq.verify(pq_signature, signed)
    except InvalidSignature:
        raise LoginError("bad_signature", "the signature does not verify") from None
    fingerprint = _key_digest(classical_der + pq_der)
    return base64.b32encode(fingerprint).decode().rstrip("=").lower()


def _key_digest(data):
    return bytes(a ^ b for a, b in zip(hashlib.sha256(data).digest(), hashlib.sha3_256(data).digest()))


def _consumer_of(envelope):
    if not isinstance(envelope, dict) or not _is_int(envelope.get("v")) or envelope["v"] != CHALLENGE_VERSION:
        return None
    fields = envelope.get("consumer")
    if not isinstance(fields, dict) or not isinstance(fields.get("place"), list):
        return None
    consumer = Consumer(fields.get("name"), tuple(fields["place"]), fields.get("role"))
    return consumer if consumer._usable() else None


def _usable_field(value, limit):
    if not isinstance(value, str):
        return False
    try:
        encoded = value.encode()
    except UnicodeEncodeError:
        return False
    return 0 < len(encoded) <= limit and not any(
        first <= ord(character) <= last for character in value for first, last in FORBIDDEN_CODE_POINTS
    )


def _callback_usable(callback):
    if not isinstance(callback, str) or len(callback) > CALLBACK_MAX or not callback.startswith(CALLBACK_SCHEME):
        return False
    host, slash, path = callback[len(CALLBACK_SCHEME):].partition("/")
    return (
        slash == "/"
        and _is_b32_host(host)
        and all(character in CALLBACK_PATH_CHARS for character in path)
    )


def _is_b32_host(host):
    if not host.endswith(B32_SUFFIX):
        return False
    label = host[: -len(B32_SUFFIX)]
    return len(label) in (B32_LABEL_CHARS, B33_LABEL_CHARS) and all(c in BASE32_LABEL_ALPHABET for c in label)


def _decode_challenge(challenge):
    if not isinstance(challenge, str) or not challenge.startswith(CHALLENGE_PREFIX):
        return None
    encoded = challenge[len(CHALLENGE_PREFIX):]
    if not encoded or any(character not in BASE64URL_CHARS for character in encoded):
        return None
    try:
        return _loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    except (ValueError, TypeError, RecursionError, binascii.Error):
        return None


def _decode(encoded):
    try:
        return _loads(base64.b64decode(encoded, validate=True))
    except (ValueError, TypeError, RecursionError, binascii.Error):
        return None


def _loads(raw):
    return json.loads(raw, object_pairs_hook=_unique_object)


def _unique_object(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("a JSON object names a key twice")
    return fields


def _compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _fresh(ts, now):
    return now - WINDOW_SECONDS <= ts <= now + WINDOW_SECONDS


def new_key():
    return os.urandom(KEY_BYTES)


def with_key(link, key):
    if len(key) != KEY_BYTES:
        raise ValueError("a key is %d bytes" % KEY_BYTES)
    return link + KEY_FIELD + base64.urlsafe_b64encode(key).decode().rstrip("=")


def seal_challenge(key, challenge):
    return _seal(key, CHALLENGE_LABEL, challenge.encode())


def answer_nonce(body):
    outer = _answer_outer(body)
    return outer["nonce"]


def answer_receipt(key, body):
    sealed = _seal(key, RECEIPT_LABEL, answer_nonce(body).encode())
    return json.dumps({"receipt": base64.b64encode(sealed).decode()})


def open_answer(key, body):
    outer = _answer_outer(body)
    try:
        sealed = base64.b64decode(outer["sealed"], validate=True)
    except (ValueError, TypeError, binascii.Error):
        raise LoginError("malformed_answer", "the answer is not base64") from None
    opened = _open(key, ANSWER_LABEL, sealed)
    try:
        inner = json.loads(opened)
        challenge, blob = inner["challenge"], inner["blob"]
    except (ValueError, TypeError, KeyError):
        raise LoginError("malformed_answer", "the answer does not read") from None
    envelope = _decode_challenge(challenge)
    if not isinstance(envelope, dict) or envelope.get("nonce") != outer["nonce"]:
        raise LoginError("malformed_answer", "the answer is for another challenge")
    return challenge, blob


def _answer_outer(body):
    try:
        outer = json.loads(body)
    except (ValueError, TypeError):
        raise LoginError("malformed_answer", "the answer is not JSON") from None
    if not isinstance(outer, dict) or not isinstance(outer.get("nonce"), str) or not isinstance(outer.get("sealed"), str):
        raise LoginError("malformed_answer", "the answer names no nonce or sealed part")
    return outer


def _aead(key, label):
    if len(key) != KEY_BYTES:
        raise LoginError("malformed_answer", "a key is %d bytes" % KEY_BYTES)
    return ChaCha20Poly1305(HKDF(algorithm=SHA256(), length=KEY_BYTES, salt=None, info=label).derive(key))


def _seal(key, label, plaintext):
    nonce = os.urandom(AEAD_NONCE_BYTES)
    return nonce + _aead(key, label).encrypt(nonce, plaintext, None)


def _open(key, label, message):
    try:
        return _aead(key, label).decrypt(message[:AEAD_NONCE_BYTES], message[AEAD_NONCE_BYTES:], None)
    except InvalidTag:
        raise LoginError("malformed_answer", "the answer is sealed under another key") from None
