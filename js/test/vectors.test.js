import assert from 'node:assert/strict';
import { createDecipheriv, hkdfSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import {
  LoginError,
  NONCE_BYTES,
  SECRET_MIN_BYTES,
  Verifier,
  WINDOW_SECONDS,
  answerNonce,
  answerReceipt,
  newKey,
  openAnswer,
  sealChallenge,
  withKey,
} from '../index.js';

const vector = JSON.parse(readFileSync(new URL('../../testdata/vectors.json', import.meta.url)));
const secret = Buffer.from(vector.secretHex, 'hex');
const { consumer, now, challenge, blob } = vector;

const PREFIX = 'bazarish://sign?c=';

function rewriteRaw(raw, edit) {
  const fields = JSON.parse(raw.toString('utf8'));
  edit(fields);
  return Buffer.from(JSON.stringify(fields));
}

function rewrite(encoded, edit) {
  return rewriteRaw(Buffer.from(encoded, 'base64'), edit).toString('base64');
}

function unlinked(link) {
  return Buffer.from(link.slice(PREFIX.length), 'base64url');
}

function rewriteChallenge(link, edit) {
  return PREFIX + rewriteRaw(unlinked(link), edit).toString('base64url');
}

async function refused(kind, verifier, testChallenge, testBlob, at = now) {
  await assert.rejects(verifier.verify(testChallenge, testBlob, at), (error) => error instanceof LoginError && error.kind === kind);
}

test('the vector verifies once', async () => {
  const verifier = new Verifier(secret, consumer);
  assert.equal(await verifier.verify(challenge, blob, now), vector.fingerprint);
  await refused('already_used', verifier, challenge, blob);
});

test('a keyDigest blob', async () => {
  const blobV2 = vector.blobV2;
  assert.equal(await new Verifier(secret, consumer).verify(challenge, blobV2, now), vector.fingerprintV2);
  for (const field of ['c2', 'p2']) {
    const spoiled = rewrite(blobV2, (fields) => { fields[field] = fields[field[0]]; });
    await refused('bad_signature', new Verifier(secret, consumer), challenge, spoiled);
  }
  await refused('malformed_blob', new Verifier(secret, consumer), challenge, rewrite(blobV2, (fields) => { delete fields.p2; }));
  const older = rewrite(blobV2, (fields) => {
    delete fields.c2;
    delete fields.p2;
  });
  assert.equal(await new Verifier(secret, consumer).verify(challenge, older, now), vector.fingerprintV2);
});

test('refusals', async (t) => {
  const reordered = { ...consumer, place: [...consumer.place].reverse() };
  const renonced = rewrite(blob, (fields) => { fields.n = Buffer.alloc(NONCE_BYTES).toString('base64'); });
  const withPqKey = (key) => rewrite(blob, (fields) => { fields.k = rewrite(fields.k, (keys) => { keys.pq = key(keys); }); });
  const flipped = (field) => rewrite(blob, (fields) => {
    const signature = Buffer.from(fields[field], 'base64');
    signature[0] ^= 1;
    fields[field] = signature.toString('base64');
  });
  const nextVersion = rewriteChallenge(challenge, (fields) => { fields.v += 1; });
  const nonAsciiTag = rewriteChallenge(challenge, (fields) => { fields.tag = 'тег'; });
  const cases = [
    ['expired', new Verifier(secret, consumer), challenge, blob, now + WINDOW_SECONDS + 1],
    ['foreign_consumer', new Verifier(secret, reordered), challenge, blob, now],
    ['unknown_challenge', new Verifier(Buffer.concat([Buffer.from('another'), secret]), consumer), challenge, blob, now],
    ['bad_signature', new Verifier(secret, consumer), challenge, renonced, now],
    ['bad_signature', new Verifier(secret, consumer), challenge, flipped('c'), now],
    ['bad_signature', new Verifier(secret, consumer), challenge, flipped('p'), now],
    ['malformed_challenge', new Verifier(secret, consumer), nextVersion, blob, now],
    ['unknown_challenge', new Verifier(secret, consumer), nonAsciiTag, blob, now],
    ['wrong_key_type', new Verifier(secret, consumer), challenge, withPqKey((keys) => keys.c), now],
    ['wrong_key_type', new Verifier(secret, consumer), challenge, withPqKey(() => vector.mldsa44PublicKey), now],
    ['malformed_blob', new Verifier(secret, consumer), challenge, challenge, now],
    ['malformed_challenge', new Verifier(secret, consumer), '%%%', blob, now],
    ['malformed_challenge', new Verifier(secret, consumer), unlinked(challenge).toString('base64'), blob, now],
    ['malformed_challenge', new Verifier(secret, consumer), `${challenge}==`, blob, now],
  ];
  for (const [index, [kind, verifier, testChallenge, testBlob, at]] of cases.entries()) {
    await t.test(`${index}: ${kind}`, () => refused(kind, verifier, testChallenge, testBlob, at));
  }
});

test('a bad blob does not burn the challenge', async () => {
  const verifier = new Verifier(secret, consumer);
  await refused('malformed_blob', verifier, challenge, challenge);
  assert.equal(await verifier.verify(challenge, blob, now), vector.fingerprint);
});

test('an issued challenge passes up to the blob', async () => {
  const verifier = new Verifier(secret, consumer);
  await refused('malformed_blob', verifier, verifier.issue(now), '');
});

test('a challenge with a callback', async () => {
  const verifier = new Verifier(secret, consumer);
  const host = consumer.place[1].slice('http://'.length);
  const callback = `http://${host}/login?step=2`;
  const issued = verifier.issue(now, callback);
  assert.equal(JSON.parse(unlinked(issued).toString('utf8')).callback, callback);
  await refused('malformed_blob', verifier, issued, '');
  const elsewhere = `${'c'.repeat(52)}.b32.i2p`;
  await refused('malformed_blob', verifier, verifier.issue(now, `http://${elsewhere}/login`), '');
  const plain = verifier.issue(now);
  for (const forged of [
    rewriteChallenge(issued, (fields) => { fields.callback = `http://${elsewhere}/login?step=2`; }),
    rewriteChallenge(issued, (fields) => { fields.callback = `http://${host}/x`; }),
    rewriteChallenge(issued, (fields) => { delete fields.callback; }),
    rewriteChallenge(plain, (fields) => { fields.callback = `http://${host}/login`; }),
  ]) {
    await refused('unknown_challenge', verifier, forged, '');
  }
  for (const callbackRefused of [
    `https://${host}/login`,
    `http://${host}:8080/login`,
    `http://${host}`,
    `http://${host}/a b`,
    `http://${host}/login#here`,
    `http://${host}/say"hi"`,
    'http://panel.example/login',
  ]) {
    assert.throws(() => verifier.issue(now, callbackRefused),
      (error) => error instanceof LoginError && error.kind === 'invalid_callback', callbackRefused);
  }
});

test('constructor refusals', () => {
  const cases = [
    ['short_secret', secret.subarray(0, SECRET_MIN_BYTES - 1), consumer],
    ['invalid_consumer', secret, { ...consumer, place: ['a', 'b', 'c', 'd', 'e'] }],
    ['invalid_consumer', secret, { ...consumer, name: 'panel\nplace: https://elsewhere' }],
  ];
  for (const [kind, testSecret, testConsumer] of cases) {
    assert.throws(() => new Verifier(testSecret, testConsumer), (error) => error.kind === kind);
  }
});

test('consumer code points', () => {
  const named = (character) => ({ ...consumer, name: `panel${character}` });
  const refused = ['\u0085', '\u009f', '؜', '‎', ' ', ' ', '‪', '‮', '⁦', '⁩', '\ud800']
    .map(named)
    .concat({ ...consumer, place: [consumer.place[0], 'http://panel⁦.b32.i2p'] });
  const allowed = ['‍', '‌', ' ', '‧', ' ', '⁥', '⁪'];
  for (const [index, testConsumer] of refused.entries()) {
    assert.throws(() => new Verifier(secret, testConsumer), (error) => error.kind === 'invalid_consumer', `refused ${index}`);
  }
  for (const [index, character] of allowed.entries()) {
    assert.doesNotThrow(() => new Verifier(secret, named(character)), `allowed ${index}`);
  }
});

const sealing = vector.sealing;
const sealingKey = Buffer.from(sealing.key, 'base64url');

test('the vector answer opens and verifies', async () => {
  assert.equal(answerNonce(sealing.answerBody), JSON.parse(unlinked(challenge)).nonce);
  const opened = openAnswer(sealingKey, sealing.answerBody);
  assert.deepEqual(opened, { challenge, blob });
  assert.equal(await new Verifier(secret, consumer).verify(opened.challenge, opened.blob, now), vector.fingerprint);
});

test('a wrong answer is refused', () => {
  const renamed = JSON.stringify({ ...JSON.parse(sealing.answerBody), nonce: '0'.repeat(32) });
  for (const wrong of [
    () => openAnswer(newKey(), sealing.answerBody),
    () => openAnswer(sealingKey, renamed),
    () => openAnswer(sealingKey, 'not json'),
    () => answerNonce('{}'),
  ]) {
    assert.throws(wrong, (error) => error instanceof LoginError && error.kind === 'malformed_answer');
  }
});

test('a sealed challenge and a keyed link', () => {
  const sealed = sealChallenge(sealingKey, challenge);
  assert.equal(sealed.length, Buffer.from(sealing.sealedChallenge, 'base64').length);
  assert.notDeepEqual(sealed, Buffer.from(sealing.sealedChallenge, 'base64'));
  assert.equal(withKey(challenge, sealingKey), sealing.keyedLink);
  assert.throws(() => withKey(challenge, Buffer.alloc(1)), RangeError);
});

test('a receipt seals the answer\'s nonce under the link key', () => {
  const nonce = answerNonce(sealing.answerBody);
  const keyFor = Buffer.from(hkdfSync('sha256', sealingKey, Buffer.alloc(0), 'bazarish sign-in receipt v1', 32));
  for (const body of [answerReceipt(sealingKey, sealing.answerBody), sealing.receiptBody]) {
    const sealed = Buffer.from(JSON.parse(body).receipt, 'base64');
    const decipher = createDecipheriv('chacha20-poly1305', keyFor, sealed.subarray(0, 12), { authTagLength: 16 });
    decipher.setAuthTag(sealed.subarray(sealed.length - 16));
    const opened = Buffer.concat([decipher.update(sealed.subarray(12, sealed.length - 16)), decipher.final()]);
    assert.equal(opened.toString(), nonce);
  }
});
