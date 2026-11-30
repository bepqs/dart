#!/usr/bin/env node
/**
 * Write test/vectors/curve448-node-1.3.2.json from bepqs 1.3.2 and the
 * @noble/curves it uses, for test/curve448_interop_test.dart.
 *
 *   - Ed448 (RFC 8032, empty context) public keys and signatures for fixed
 *     57-byte secrets and messages, from noble's ed448;
 *   - X448 (RFC 7748) public keys and a shared secret for fixed 56-byte
 *     scalars, from noble's x448;
 *   - HybridKey public exports for versions 10 to 13 (X25519 + X448 + Ed448 +
 *     Ed25519), keys A (name interop-a, irv 32 bytes of 0x11) and B
 *     (interop-b, 0x22), as gen-vectors.js does for version 22;
 *   - a version 12 HybridSign by A over sha256("bepqs-dart-interop-v1");
 *   - a Block version 11 in KEY mode from A to B with version 12 keys,
 *     signed and unsigned (random IVs: the test only opens them).
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bepqs = require('bepqs');
const { ed448, x448 } = require('@noble/curves/ed448');

const out = path.join(__dirname, '../../test/vectors/curve448-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');
const bytes = (n, f) => Buffer.from([...Array(n).keys()].map(f));

async function unlock(name, byte, version) {
  const key = new bepqs.hybridKey();
  await key.unlock(name, Buffer.alloc(32, byte), version);
  return key;
}

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const edSecrets = [bytes(57, (i) => i), bytes(57, (i) => (i * 13 + 7) & 0xff)];
  const messages = [Buffer.alloc(0), Buffer.from([0x03]), Buffer.from('bepqs-dart-interop-v1')];
  const ed = [];
  for (const secret of edSecrets) {
    const signatures = messages.map((m) => ({ message: hex(m), signature: hex(ed448.sign(m, secret)) }));
    ed.push({ secret: hex(secret), public: hex(ed448.getPublicKey(secret)), signatures });
  }

  const xa = bytes(56, (i) => i + 1);
  const xb = bytes(56, (i) => (255 - i) & 0xff);
  const x = {
    a: hex(xa),
    b: hex(xb),
    aPublic: hex(x448.getPublicKey(xa)),
    bPublic: hex(x448.getPublicKey(xb)),
    shared: hex(x448.getSharedSecret(xa, x448.getPublicKey(xb))),
  };

  const hybrid = [];
  for (const version of [10, 11, 12, 13]) {
    const a = await unlock('interop-a', 0x11, version);
    const b = await unlock('interop-b', 0x22, version);
    hybrid.push({ version, a: hex(await a.toBuffer()), aId: hex(a.id), b: hex(await b.toBuffer()), bId: hex(b.id) });
  }

  const a = await unlock('interop-a', 0x11, 12);
  const b = await unlock('interop-b', 0x22, 12);
  const message = Buffer.from('bepqs-dart-interop-v1');
  const digest = crypto.createHash('sha256').update(message).digest();
  const plain = Buffer.from('block-plaintext-v12-keys');
  const block = new bepqs.block(11);
  block.setEmitter(a);
  block.setReceiver(b);

  const doc = {
    bepqs: pkg.version,
    noble: JSON.parse(fs.readFileSync(path.join(__dirname, 'node_modules/@noble/curves/package.json'), 'utf8')).version,
    ed448: ed,
    x448: x,
    hybrid,
    sign: { version: 12, sha256: hex(digest), signature: hex(await a.sign(digest)) },
    block: {
      version: 11,
      keyVersion: 12,
      plaintext: hex(plain),
      unsigned: hex(await block.encrypt(plain, false)),
      signed: hex(await block.encrypt(plain, true)),
    },
  };
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n');
  console.log('wrote', out);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
