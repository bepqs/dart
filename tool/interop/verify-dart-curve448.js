#!/usr/bin/env node
/**
 * Check blocks written by test/curve448_interop_test.dart: bepqs 1.3.2 must
 * open a Block version 11 in KEY mode from key A to key B with version 12
 * keys (X448 and Ed448), signed and unsigned.
 *
 * Usage: node verify-dart-curve448.js <dart-curve448-out.json>
 */
const fs = require('fs');
const bepqs = require('bepqs');

const file = process.argv[2];
if (!file) {
  console.error('usage: node verify-dart-curve448.js <dart-curve448-out.json>');
  process.exit(2);
}

const hex = (b) => Buffer.from(b).toString('hex');

async function unlock(name, byte) {
  const key = new bepqs.hybridKey();
  await key.unlock(name, Buffer.alloc(32, byte), 12);
  return key;
}

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  const block = new bepqs.block(11);
  block.setEmitter(await unlock('interop-a', 0x11));
  block.setReceiver(await unlock('interop-b', 0x22));
  if (hex(await block.decrypt(Buffer.from(doc.unsigned, 'hex'), false)) !== doc.plaintext) throw new Error('unsigned block differs');
  if (hex(await block.decrypt(Buffer.from(doc.signed, 'hex'), true)) !== doc.plaintext) throw new Error('signed block differs');
  console.log('OK: Node opened the Dart blocks between version 12 keys (signed and unsigned)');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
