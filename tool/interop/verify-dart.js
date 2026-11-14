#!/usr/bin/env node
/**
 * Check a file written by the Dart interop test.
 * Usage: node verify-dart.js <dart-interop-out.json>
 *
 * The JSON must contain hex fields:
 *   sha256, signature, plaintext, blockUnsigned, blockSigned
 * produced by Dart HybridKey v22 for the same fixed names and IRVs
 * as gen-vectors.js.
 */
const fs = require('fs');
const bepqs = require('bepqs');

const file = process.argv[2];
if (!file) {
  console.error('usage: node verify-dart.js <dart-interop-out.json>');
  process.exit(2);
}

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Buffer.from(s, 'hex');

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
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  const a = await unlock('interop-a', 0x11);
  const b = await unlock('interop-b', 0x22);
  const aPub = hex(await a.toBuffer());
  const bPub = hex(await b.toBuffer());
  if (doc.aPublic !== aPub) throw new Error('Dart public export A does not match Node');
  if (doc.bPublic !== bPub) throw new Error('Dart public export B does not match Node');
  await a.verify(unhex(doc.sha256), unhex(doc.signature));
  const block = new bepqs.block(11);
  block.setEmitter(a);
  block.setReceiver(b);
  const plain = unhex(doc.plaintext);
  const openedU = await block.decrypt(unhex(doc.blockUnsigned), false);
  const openedS = await block.decrypt(unhex(doc.blockSigned), true);
  if (!openedU.equals(plain)) throw new Error('unsigned block plaintext mismatch');
  if (!openedS.equals(plain)) throw new Error('signed block plaintext mismatch');
  console.log('verify-dart ok');
  console.log('bepqs', pkg.version);
  console.log('signatureBytes', doc.signature.length / 2);
  console.log('unsignedBytes', doc.blockUnsigned.length / 2);
  console.log('signedBytes', doc.blockSigned.length / 2);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
