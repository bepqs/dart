#!/usr/bin/env node
/**
 * Check PIN blocks written by test/pin_block_interop_test.dart: pin.js
 * (bepqs 1.3.2) must derive the same private key from the phrase and open
 * each block.
 *
 * Usage: node verify-dart-pin-blocks.js <dart-pin-blocks-out.json>
 */
const fs = require('fs');
const bepqs = require('bepqs');

const file = process.argv[2];
if (!file) {
  console.error('usage: node verify-dart-pin-blocks.js <dart-pin-blocks-out.json>');
  process.exit(2);
}

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Buffer.from(s, 'hex');

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  for (const v of doc.vectors) {
    const pin = new bepqs.pinBlock(v.irv ? { irv: unhex(v.irv) } : undefined);
    await pin.fromBuffer(unhex(v.pin));
    await pin.unlock(v.phrase, v.context ? unhex(v.context) : undefined);
    if (hex(pin.private) !== v.private) throw new Error(`${v.label}: private key differs`);
    const plain = await pin.decrypt(unhex(v.block));
    if (hex(plain) !== doc.plaintext) throw new Error(`${v.label}: plaintext differs`);
  }
  console.log(`OK: Node opened all ${doc.vectors.length} Dart PIN blocks`);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
