#!/usr/bin/env node
/**
 * Check a user wallet written by test/user_wallet_password_test.dart:
 * userWallet.js (bepqs 1.3.2) must find each password slot under the id Dart
 * gave it and open the IRV with it.
 *
 * Usage: node verify-dart-user-wallet.js <dart-user-wallet-out.json>
 */
const fs = require('fs');
const bepqs = require('bepqs');

const file = process.argv[2];
if (!file) {
  console.error('usage: node verify-dart-user-wallet.js <dart-user-wallet-out.json>');
  process.exit(2);
}

const hex = (b) => Buffer.from(b).toString('hex');

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  for (const slot of doc.slots) {
    const wallet = new bepqs.userWallet();
    await wallet.fromBuffer(Buffer.from(doc.buffer, 'base64'));
    const password = Buffer.from(slot.password, 'hex');
    const found = await wallet.searchPassword(password);
    if (!found) throw new Error(`no slot for password ${slot.password}`);
    if (hex(found.id) !== slot.id) throw new Error(`slot id ${hex(found.id)} != Dart ${slot.id}`);
    await wallet.unlock(password);
    if (hex(wallet.irv) !== doc.irv) throw new Error('IRV does not match');
  }
  console.log(`OK: Node opened all ${doc.slots.length} slots of the Dart v${doc.version} wallet`);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
