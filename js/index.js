import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPublicKey,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
  verify,
} from 'node:crypto';

const CHALLENGE_VERSION = 1;
export const WINDOW_SECONDS = 300;
export const NONCE_BYTES = 16;
export const SECRET_MIN_BYTES = 32;
const NAME_MAX = 96;
const PLACE_MAX = 256;
const ROLE_MAX = 48;
const PLACES_MAX = 4;
const SIGNED_VERSION = 'v2';
const LOGIN_METHOD = 'BZ-LOGIN';
const LOGIN_PATH = '/portal/login';
const CHALLENGE_PREFIX = 'bazarish://sign?c=';
const CALLBACK_MAX = 256;
const CALLBACK_SCHEME = 'http://';
const B32_HOST = /^(?:[a-z2-7]{52}|[a-z2-7]{56})\.b32\.i2p$/;
const CALLBACK_PATH = /^[A-Za-z0-9\-._~!$&'()*+,;=:@/?%]*$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
// SignInWithKey.md, "The consumer".
const FORBIDDEN_CODE_POINTS = [
  [0x0000, 0x001f],
  [0x007f, 0x009f],
  [0x061c, 0x061c],
  [0x200e, 0x200f],
  [0x2028, 0x202e],
  [0x2066, 0x2069],
];
const MILLISECONDS_PER_SECOND = 1000;
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const BASE32_BITS = 5;
const BYTE_BITS = 8;
// SignInWithKey.md, "The key".
const KEY_BYTES = 32;
const KEY_FIELD = '&key=';
const AEAD = 'chacha20-poly1305';
const AEAD_NONCE_BYTES = 12;
const AEAD_TAG_BYTES = 16;
const CHALLENGE_LABEL = 'bazarish sign-in challenge v1';
const ANSWER_LABEL = 'bazarish sign-in answer v1';
const RECEIPT_LABEL = 'bazarish sign-in receipt v1';
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const DECIMAL = /^-?[0-9]+$/;
const INT64_BITS = 63n;
const INT64_MIN = -(1n << INT64_BITS);
const INT64_MAX = (1n << INT64_BITS) - 1n;

export class LoginError extends Error {
  constructor(kind, message) {
    super(message);
    this.name = 'LoginError';
    this.kind = kind;
  }
}

export class MemoryNonceStore {
  #seen = new Map();

  consume(nonce, now, until) {
    for (const [seen, expires] of this.#seen) {
      if (expires < now) {
        this.#seen.delete(seen);
      }
    }
    if (this.#seen.has(nonce)) {
      return false;
    }
    this.#seen.set(nonce, until);
    return true;
  }
}

export class Verifier {
  #secret;
  #canonical;
  #store;

  constructor(secret, consumer, store = new MemoryNonceStore()) {
    if (Buffer.byteLength(secret) < SECRET_MIN_BYTES) {
      throw new LoginError('short_secret', 'the secret is shorter than 32 bytes');
    }
    if (!usable(consumer)) {
      throw new LoginError('invalid_consumer', "the consumer breaks the protocol's limits");
    }
    this.#secret = Buffer.from(secret);
    this.#canonical = canonical(consumer);
    this.#store = store;
  }

  // A callback names where the client may send the blob itself.
  issue(now = currentSeconds(), callback = undefined) {
    if (callback !== undefined && !callbackUsable(callback)) {
      throw new LoginError('invalid_callback', 'the callback is not an http path on a .b32.i2p address');
    }
    const ts = Math.floor(now);
    const nonce = randomBytes(NONCE_BYTES).toString('hex');
    const head = callback === undefined ? '' : `"callback":"${callback}",`;
    const challenge = `{${head}"consumer":${this.#canonical},"nonce":"${nonce}","tag":"${this.#tag(nonce, ts, callback ?? '')}",`
      + `"ts":${ts},"v":${CHALLENGE_VERSION}}`;
    return CHALLENGE_PREFIX + Buffer.from(challenge).toString('base64url');
  }

  async verify(challenge, blob, now = currentSeconds()) {
    const envelope = decodeChallenge(challenge);
    if (envelope?.v !== CHALLENGE_VERSION || !usable(envelope.consumer)
        || !Number.isSafeInteger(envelope.ts) || typeof envelope.nonce !== 'string'
        || (envelope.callback !== undefined && typeof envelope.callback !== 'string')) {
      throw new LoginError('malformed_challenge', 'this is not a login challenge');
    }
    if (canonical(envelope.consumer) !== this.#canonical) {
      throw new LoginError('foreign_consumer', 'the challenge names another consumer');
    }
    if (!fresh(envelope.ts, now)) {
      throw new LoginError('expired', 'the challenge has expired');
    }
    const expected = Buffer.from(this.#tag(envelope.nonce, envelope.ts, envelope.callback ?? ''));
    const presented = Buffer.from(String(envelope.tag));
    if (presented.length !== expected.length || !timingSafeEqual(presented, expected)) {
      throw new LoginError('unknown_challenge', 'the challenge was not issued here');
    }
    const fingerprint = verifyBlob(blob, challenge, now);
    if (!await this.#store.consume(envelope.nonce, now, envelope.ts + WINDOW_SECONDS)) {
      throw new LoginError('already_used', 'the challenge has already been used');
    }
    return fingerprint;
  }

  #tag(nonce, ts, callback) {
    return createHmac('sha256', this.#secret)
      .update(`${nonce}\n${ts}\n${this.#canonical}\n${callback}`).digest('hex');
  }
}

function verifyBlob(blob, challenge, now) {
  const malformed = new LoginError('malformed_blob', 'this is not a login signature');
  const fields = decode(blob);
  if (!['k', 't', 'n', 'c', 'p'].every((name) => typeof fields?.[name] === 'string') || fields.n === ''
      || !DECIMAL.test(fields.t) || BigInt(fields.t) < INT64_MIN || BigInt(fields.t) > INT64_MAX) {
    throw malformed;
  }
  const keys = decode(fields.k);
  if (![keys?.c, keys?.pq, fields.c, fields.p].every((value) => typeof value === 'string' && BASE64.test(value))) {
    throw malformed;
  }
  const t = Number(fields.t);
  if (!fresh(t, now)) {
    throw new LoginError('expired', 'the signature has expired');
  }
  const classicalDer = Buffer.from(keys.c, 'base64');
  const pqDer = Buffer.from(keys.pq, 'base64');
  let classical;
  let pq;
  try {
    classical = createPublicKey({ key: classicalDer, format: 'der', type: 'spki' });
    pq = createPublicKey({ key: pqDer, format: 'der', type: 'spki' });
  } catch {
    throw malformed;
  }
  if (!exactDer(classical, classicalDer) || !exactDer(pq, pqDer)) {
    throw malformed;
  }
  if (classical.asymmetricKeyType !== 'ed25519' || pq.asymmetricKeyType !== 'ml-dsa-65') {
    throw new LoginError('wrong_key_type', 'a key of the wrong type');
  }
  const digest = keyDigest(Buffer.from(challenge)).toString('hex');
  const signed = Buffer.from(`${SIGNED_VERSION}\n${t}\n${LOGIN_METHOD}\n${LOGIN_PATH}\n${digest}\n${fields.n}\n`);
  if (!verify(null, signed, classical, Buffer.from(fields.c, 'base64'))
      || !verify(null, signed, pq, Buffer.from(fields.p, 'base64'))) {
    throw new LoginError('bad_signature', 'the signature does not verify');
  }
  return base32(keyDigest(Buffer.concat([classicalDer, pqDer])));
}

function exactDer(key, der) {
  return key.export({ format: 'der', type: 'spki' }).equals(der);
}

function keyDigest(data) {
  const digest = createHash('sha256').update(data).digest();
  const keccak = createHash('sha3-256').update(data).digest();
  for (let at = 0; at < digest.length; at += 1) {
    digest[at] ^= keccak[at];
  }
  return digest;
}

function usable(consumer) {
  return usableField(consumer?.name, NAME_MAX) && usableField(consumer?.role, ROLE_MAX)
    && Array.isArray(consumer.place) && consumer.place.length > 0 && consumer.place.length <= PLACES_MAX
    && consumer.place.every((place) => usableField(place, PLACE_MAX));
}

function usableField(value, limit) {
  if (typeof value !== 'string' || value === '' || !value.isWellFormed() || Buffer.byteLength(value) > limit) {
    return false;
  }
  return ![...value].some((character) => {
    const codePoint = character.codePointAt(0);
    return FORBIDDEN_CODE_POINTS.some(([first, last]) => codePoint >= first && codePoint <= last);
  });
}

function canonical(consumer) {
  return JSON.stringify({ name: consumer.name, place: consumer.place, role: consumer.role });
}

function callbackUsable(callback) {
  if (typeof callback !== 'string' || callback.length > CALLBACK_MAX || !callback.startsWith(CALLBACK_SCHEME)) {
    return false;
  }
  const rest = callback.slice(CALLBACK_SCHEME.length);
  const slash = rest.indexOf('/');
  if (slash < 0) {
    return false;
  }
  const host = rest.slice(0, slash);
  return B32_HOST.test(host) && CALLBACK_PATH.test(rest.slice(slash));
}

function decodeChallenge(challenge) {
  if (typeof challenge !== 'string' || !challenge.startsWith(CHALLENGE_PREFIX)) {
    return undefined;
  }
  const encoded = challenge.slice(CHALLENGE_PREFIX.length);
  if (!BASE64URL.test(encoded)) {
    return undefined;
  }
  return parseUnique(Buffer.from(encoded, 'base64url').toString('utf8'));
}

function decode(encoded) {
  if (typeof encoded !== 'string' || !BASE64.test(encoded)) {
    return undefined;
  }
  return parseUnique(Buffer.from(encoded, 'base64').toString('utf8'));
}

function parseUnique(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  return uniqueKeys(text) ? parsed : undefined;
}

function uniqueKeys(text) {
  const nesting = [];
  for (let at = 0; at < text.length; at += 1) {
    const character = text[at];
    const object = nesting.at(-1);
    if (character === '"') {
      let end = at + 1;
      while (text[end] !== '"') {
        end += text[end] === '\\' ? 2 : 1;
      }
      if (object?.expectsKey) {
        const key = JSON.parse(text.slice(at, end + 1));
        if (object.keys.has(key)) {
          return false;
        }
        object.keys.add(key);
        object.expectsKey = false;
      }
      at = end;
    } else if (character === '{') {
      nesting.push({ keys: new Set(), expectsKey: true });
    } else if (character === '[') {
      nesting.push(null);
    } else if (character === '}' || character === ']') {
      nesting.pop();
    } else if (character === ',' && object) {
      object.expectsKey = true;
    }
  }
  return true;
}

function base32(bytes) {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << BYTE_BITS) | byte;
    bits += BYTE_BITS;
    while (bits >= BASE32_BITS) {
      bits -= BASE32_BITS;
      out += BASE32_ALPHABET[(buffer >> bits) & ((1 << BASE32_BITS) - 1)];
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(buffer << (BASE32_BITS - bits)) & ((1 << BASE32_BITS) - 1)];
  }
  return out;
}

function fresh(ts, now) {
  return ts >= now - WINDOW_SECONDS && ts <= now + WINDOW_SECONDS;
}

function currentSeconds() {
  return Math.floor(Date.now() / MILLISECONDS_PER_SECOND);
}

export function newKey() {
  return randomBytes(KEY_BYTES);
}

export function withKey(link, key) {
  if (key.length !== KEY_BYTES) {
    throw new RangeError(`a key is ${KEY_BYTES} bytes`);
  }
  return link + KEY_FIELD + Buffer.from(key).toString('base64url');
}

export function sealChallenge(key, challenge) {
  return seal(key, CHALLENGE_LABEL, Buffer.from(challenge, 'utf8'));
}

export function answerNonce(body) {
  return answerOuter(body).nonce;
}

export function answerReceipt(key, body) {
  const sealed = seal(key, RECEIPT_LABEL, Buffer.from(answerNonce(body)));
  return JSON.stringify({ receipt: sealed.toString('base64') });
}

export function openAnswer(key, body) {
  const outer = answerOuter(body);
  if (!BASE64.test(outer.sealed)) {
    throw new LoginError('malformed_answer', 'the answer is not base64');
  }
  const opened = open(key, ANSWER_LABEL, Buffer.from(outer.sealed, 'base64'));
  let inner;
  try {
    inner = JSON.parse(opened.toString('utf8'));
  } catch {
    throw new LoginError('malformed_answer', 'the answer does not read');
  }
  if (typeof inner?.challenge !== 'string' || typeof inner?.blob !== 'string') {
    throw new LoginError('malformed_answer', 'the answer does not read');
  }
  if (decodeChallenge(inner.challenge)?.nonce !== outer.nonce) {
    throw new LoginError('malformed_answer', 'the answer is for another challenge');
  }
  return { challenge: inner.challenge, blob: inner.blob };
}

function answerOuter(body) {
  let outer;
  try {
    outer = JSON.parse(body);
  } catch {
    throw new LoginError('malformed_answer', 'the answer is not JSON');
  }
  if (typeof outer?.nonce !== 'string' || typeof outer?.sealed !== 'string') {
    throw new LoginError('malformed_answer', 'the answer names no nonce or sealed part');
  }
  return outer;
}

function sealingKey(key, label) {
  if (key.length !== KEY_BYTES) {
    throw new LoginError('malformed_answer', `a key is ${KEY_BYTES} bytes`);
  }
  return Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), label, KEY_BYTES));
}

function seal(key, label, plaintext) {
  const nonce = randomBytes(AEAD_NONCE_BYTES);
  const cipher = createCipheriv(AEAD, sealingKey(key, label), nonce, { authTagLength: AEAD_TAG_BYTES });
  return Buffer.concat([nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function open(key, label, message) {
  if (message.length < AEAD_NONCE_BYTES + AEAD_TAG_BYTES) {
    throw new LoginError('malformed_answer', 'the answer is too short');
  }
  const nonce = message.subarray(0, AEAD_NONCE_BYTES);
  const tag = message.subarray(message.length - AEAD_TAG_BYTES);
  const body = message.subarray(AEAD_NONCE_BYTES, message.length - AEAD_TAG_BYTES);
  const decipher = createDecipheriv(AEAD, sealingKey(key, label), nonce, { authTagLength: AEAD_TAG_BYTES });
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new LoginError('malformed_answer', 'the answer is sealed under another key');
  }
}
