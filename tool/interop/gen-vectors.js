#!/usr/bin/env node
/**
 * Write test/vectors/interop-node-1.3.2.json from bepqs 1.3.2.
 *
 * Fixed inputs:
 *   key A  name=interop-a  irv=32 bytes of 0x11  version 22
 *   key B  name=interop-b  irv=32 bytes of 0x22  version 22
 *   message = utf8 "bepqs-dart-interop-v1"
 *   HybridSign is over sha256(message)
 *   Block v11 KEY mode, plaintext utf8 "block-plaintext-v1", A -> B
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bepqs = require('bepqs');

const out = path.join(__dirname, '../../test/vectors/interop-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');

async function unlock(name, byte) {
  const key = new bepqs.hybridKey();
  await key.unlock(name, Buffer.alloc(32, byte), 22);
  return key;
}

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }
  const a = await unlock('interop-a', 0x11);
  const b = await unlock('interop-b', 0x22);
  const message = Buffer.from('bepqs-dart-interop-v1');
  const digest = crypto.createHash('sha256').update(message).digest();
  const signature = await a.sign(digest);
  const plain = Buffer.from('block-plaintext-v1');
  const block = new bepqs.block(11);
  block.setEmitter(a);
  block.setReceiver(b);
  const unsigned = await block.encrypt(plain, false);
  const signed = await block.encrypt(plain, true);
  const doc = {
    bepqs: pkg.version,
    version: 22,
    blockVersion: 11,
    a: { name: 'interop-a', irv: '11'.repeat(32), public: hex(await a.toBuffer()), id: hex(a.id) },
    b: { name: 'interop-b', irv: '22'.repeat(32), public: hex(await b.toBuffer()), id: hex(b.id) },
    message: hex(message),
    sha256: hex(digest),
    signature: hex(signature),
    plaintext: hex(plain),
    blockUnsigned: hex(unsigned),
    blockSigned: hex(signed),
  };
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(doc));
  console.log('wrote', out);
  console.log('bytes', fs.statSync(out).size);
  console.log('idA', doc.a.id);
  console.log('idB', doc.b.id);
  console.log('sigBytes', doc.signature.length / 2);
  console.log('unsignedBytes', doc.blockUnsigned.length / 2);
  console.log('signedBytes', doc.blockSigned.length / 2);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
