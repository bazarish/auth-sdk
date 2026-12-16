import base64
import json
import pathlib
import unittest

import bazarish_auth
from bazarish_auth import (
    CHALLENGE_VERSION,
    NONCE_BYTES,
    SECRET_MIN_BYTES,
    WINDOW_SECONDS,
    Consumer,
    LoginError,
    Verifier,
    answer_nonce,
    answer_receipt,
    new_key,
    open_answer,
    seal_challenge,
    with_key,
)

VECTOR = json.loads((pathlib.Path(__file__).parents[2] / "testdata" / "vectors.json").read_text())
SECRET = bytes.fromhex(VECTOR["secretHex"])
CONSUMER = Consumer(VECTOR["consumer"]["name"], VECTOR["consumer"]["place"], VECTOR["consumer"]["role"])
NOW = VECTOR["now"]


PREFIX = "bazarish://sign?c="


def rewrite(encoded, edit):
    return base64.b64encode(rewrite_raw(base64.b64decode(encoded), edit)).decode()


def unlinked(challenge):
    encoded = challenge[len(PREFIX):]
    return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))


def rewrite_challenge(challenge, edit):
    return PREFIX + base64.urlsafe_b64encode(rewrite_raw(unlinked(challenge), edit)).decode().rstrip("=")


def rewrite_raw(raw, edit):
    fields = json.loads(raw)
    edit(fields)
    return json.dumps(fields).encode()


def with_pq_key(key):
    return rewrite(VECTOR["blob"], lambda fields: fields.update(k=rewrite(fields["k"], lambda keys: keys.update(pq=key(keys)))))


def flipped(field):
    def flip(fields):
        signature = bytearray(base64.b64decode(fields[field]))
        signature[0] ^= 1
        fields[field] = base64.b64encode(signature).decode()

    return rewrite(VECTOR["blob"], flip)


class VectorTest(unittest.TestCase):
    def test_answer_receipt(self):
        sealing = VECTOR["sealing"]
        key = base64.urlsafe_b64decode(sealing["key"] + "=" * (-len(sealing["key"]) % 4))
        nonce = answer_nonce(sealing["answerBody"])
        for body in (answer_receipt(key, sealing["answerBody"]), sealing["receiptBody"]):
            sealed = base64.b64decode(json.loads(body)["receipt"])
            self.assertEqual(bazarish_auth._open(key, bazarish_auth.RECEIPT_LABEL, sealed).decode(), nonce)
            with self.assertRaises(LoginError):
                bazarish_auth._open(key, bazarish_auth.ANSWER_LABEL, sealed)

    def refused(self, kind, verifier, challenge, blob, now=NOW):
        with self.assertRaises(LoginError) as caught:
            verifier.verify(challenge, blob, now)
        self.assertEqual(caught.exception.kind, kind)

    def test_vector_verifies_once(self):
        verifier = Verifier(SECRET, CONSUMER)
        self.assertEqual(verifier.verify(VECTOR["challenge"], VECTOR["blob"], NOW), VECTOR["fingerprint"])
        self.refused("already_used", verifier, VECTOR["challenge"], VECTOR["blob"])

    def test_key_digest_blob(self):
        challenge, blob = VECTOR["challenge"], VECTOR["blobV2"]
        self.assertEqual(Verifier(SECRET, CONSUMER).verify(challenge, blob, NOW), VECTOR["fingerprintV2"])
        for field in ("c2", "p2"):
            spoiled = rewrite(blob, lambda fields, field=field: fields.update({field: fields[field[0]]}))
            self.refused("bad_signature", Verifier(SECRET, CONSUMER), challenge, spoiled)
        self.refused("malformed_blob", Verifier(SECRET, CONSUMER), challenge, rewrite(blob, lambda fields: fields.pop("p2")))
        older = rewrite(blob, lambda fields: (fields.pop("c2"), fields.pop("p2")))
        self.assertEqual(Verifier(SECRET, CONSUMER).verify(challenge, older, NOW), VECTOR["fingerprintV2"])

    def test_refusals(self):
        challenge, blob = VECTOR["challenge"], VECTOR["blob"]
        reordered = Consumer(CONSUMER.name, list(reversed(CONSUMER.place)), CONSUMER.role)
        renonced = rewrite(blob, lambda fields: fields.update(n=base64.b64encode(bytes(NONCE_BYTES)).decode()))
        cases = [
            ("expired", Verifier(SECRET, CONSUMER), challenge, blob, NOW + WINDOW_SECONDS + 1),
            ("foreign_consumer", Verifier(SECRET, reordered), challenge, blob, NOW),
            ("unknown_challenge", Verifier(b"another" + SECRET, CONSUMER), challenge, blob, NOW),
            ("bad_signature", Verifier(SECRET, CONSUMER), challenge, renonced, NOW),
            ("bad_signature", Verifier(SECRET, CONSUMER), challenge, flipped("c"), NOW),
            ("bad_signature", Verifier(SECRET, CONSUMER), challenge, flipped("p"), NOW),
            ("malformed_challenge", Verifier(SECRET, CONSUMER), rewrite_challenge(challenge, lambda f: f.update(v=CHALLENGE_VERSION + 1)), blob, NOW),
            ("unknown_challenge", Verifier(SECRET, CONSUMER), rewrite_challenge(challenge, lambda f: f.update(tag="тег")), blob, NOW),
            ("wrong_key_type", Verifier(SECRET, CONSUMER), challenge, with_pq_key(lambda keys: keys["c"]), NOW),
            ("wrong_key_type", Verifier(SECRET, CONSUMER), challenge, with_pq_key(lambda keys: VECTOR["mldsa44PublicKey"]), NOW),
            ("malformed_blob", Verifier(SECRET, CONSUMER), challenge, challenge, NOW),
            ("malformed_challenge", Verifier(SECRET, CONSUMER), "%%%", blob, NOW),
            ("malformed_challenge", Verifier(SECRET, CONSUMER), base64.b64encode(unlinked(challenge)).decode(), blob, NOW),
            ("malformed_challenge", Verifier(SECRET, CONSUMER), challenge + "==", blob, NOW),
        ]
        for kind, verifier, case_challenge, case_blob, now in cases:
            with self.subTest(kind):
                self.refused(kind, verifier, case_challenge, case_blob, now)

    def test_bad_blob_does_not_burn_the_challenge(self):
        verifier = Verifier(SECRET, CONSUMER)
        self.refused("malformed_blob", verifier, VECTOR["challenge"], VECTOR["challenge"])
        self.assertEqual(verifier.verify(VECTOR["challenge"], VECTOR["blob"], NOW), VECTOR["fingerprint"])

    def test_issued_challenge_passes_up_to_the_blob(self):
        verifier = Verifier(SECRET, CONSUMER)
        self.refused("malformed_blob", verifier, verifier.issue(NOW), "")

    def test_issue_with_callback(self):
        verifier = Verifier(SECRET, CONSUMER)
        host = CONSUMER.place[1][len("http://"):]
        callback = f"http://{host}/login?step=2"
        challenge = verifier.issue(NOW, callback)
        self.assertEqual(json.loads(unlinked(challenge))["callback"], callback)
        self.refused("malformed_blob", verifier, challenge, "")
        elsewhere = "c" * 52 + ".b32.i2p"
        self.refused("malformed_blob", verifier, verifier.issue(NOW, f"http://{elsewhere}/login"), "")
        plain = verifier.issue(NOW)
        forged = [
            rewrite_challenge(challenge, lambda fields: fields.update(callback=f"http://{elsewhere}/login?step=2")),
            rewrite_challenge(challenge, lambda fields: fields.update(callback=f"http://{host}/x")),
            rewrite_challenge(challenge, lambda fields: fields.pop("callback")),
            rewrite_challenge(plain, lambda fields: fields.update(callback=f"http://{host}/login")),
        ]
        for edited in forged:
            self.refused("unknown_challenge", verifier, edited, "")
        for refused in [
            f"https://{host}/login",
            f"http://{host}:8080/login",
            f"http://{host}",
            f"http://{host}/a b",
            f"http://{host}/login#here",
            f'http://{host}/say"hi"',
            "http://panel.example/login",
        ]:
            with self.subTest(refused):
                with self.assertRaises(LoginError) as caught:
                    verifier.issue(NOW, refused)
                self.assertEqual(caught.exception.kind, "invalid_callback")

    def test_constructor_refusals(self):
        cases = [
            ("short_secret", SECRET[: SECRET_MIN_BYTES - 1], CONSUMER),
            ("invalid_consumer", SECRET, Consumer(CONSUMER.name, ["a", "b", "c", "d", "e"], CONSUMER.role)),
            ("invalid_consumer", SECRET, Consumer("panel\nplace: https://elsewhere", CONSUMER.place, CONSUMER.role)),
        ]
        for kind, secret, consumer in cases:
            with self.subTest(kind):
                with self.assertRaises(LoginError) as caught:
                    Verifier(secret, consumer)
                self.assertEqual(caught.exception.kind, kind)

    def test_consumer_code_points(self):
        refused = ["\u0085", "\u009f", "؜", "‎", " ", " ", "‪", "‮", "⁦", "⁩", "\ud800"]
        allowed = ["‍", "‌", " ", "‧", " ", "⁥", "⁪"]
        consumers = [Consumer(f"panel{character}", CONSUMER.place, CONSUMER.role) for character in refused]
        consumers.append(Consumer(CONSUMER.name, [CONSUMER.place[0], "http://panel⁦.b32.i2p"], CONSUMER.role))
        for consumer in consumers:
            with self.subTest(ascii(consumer)):
                with self.assertRaises(LoginError) as caught:
                    Verifier(SECRET, consumer)
                self.assertEqual(caught.exception.kind, "invalid_consumer")
        for character in allowed:
            with self.subTest(ascii(character)):
                Verifier(SECRET, Consumer(f"panel{character}", CONSUMER.place, CONSUMER.role))


class SealingTest(unittest.TestCase):
    SEALING = VECTOR["sealing"]

    def key(self):
        encoded = self.SEALING["key"]
        return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))

    def test_vector_answer_opens_and_verifies(self):
        body = self.SEALING["answerBody"]
        self.assertEqual(answer_nonce(body), json.loads(unlinked(VECTOR["challenge"]))["nonce"])
        challenge, blob = open_answer(self.key(), body)
        self.assertEqual((challenge, blob), (VECTOR["challenge"], VECTOR["blob"]))
        self.assertEqual(Verifier(SECRET, CONSUMER).verify(challenge, blob, NOW), VECTOR["fingerprint"])

    def test_answer_refusals(self):
        body = self.SEALING["answerBody"]
        for wrong in (lambda: open_answer(new_key(), body),
                      lambda: open_answer(self.key(), json.dumps(dict(json.loads(body), nonce="0" * 32))),
                      lambda: open_answer(self.key(), "not json"),
                      lambda: answer_nonce("{}")):
            with self.assertRaises(LoginError) as raised:
                wrong()
            self.assertEqual(raised.exception.kind, "malformed_answer")

    def test_vector_challenge_opens(self):
        sealed = base64.b64decode(self.SEALING["sealedChallenge"])
        opened = bazarish_auth._open(self.key(), bazarish_auth.CHALLENGE_LABEL, sealed)
        self.assertEqual(opened.decode(), VECTOR["challenge"])
        mine = seal_challenge(self.key(), VECTOR["challenge"])
        self.assertNotEqual(mine, sealed)
        self.assertEqual(bazarish_auth._open(self.key(), bazarish_auth.CHALLENGE_LABEL, mine).decode(), VECTOR["challenge"])

    def test_keyed_link(self):
        self.assertEqual(with_key(VECTOR["challenge"], self.key()), self.SEALING["keyedLink"])
        with self.assertRaises(ValueError):
            with_key(VECTOR["challenge"], b"short")


if __name__ == "__main__":
    unittest.main()
