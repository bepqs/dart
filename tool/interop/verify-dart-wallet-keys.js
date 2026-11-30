#!/usr/bin/env node
/**
 * Check a wallet written by test/wallet_key_list_test.dart: userWallet.js and
 * keys.js (bepqs 1.3.2) must open it with its password, read the same key list
 * (names in the same order, versions, revoked) and derive the same public keys
 * Dart derived.
 *
 * Usage: node verify-dart-wallet-keys.js <dart-wallet-keys-out.json>
 */
const fs = require('fs');
const bepqs = require('bepqs');

const file = process.argv[2];
if (!file) {
  console.error('usage: node verify-dart-wallet-keys.js <dart-wallet-keys-out.json>');
  process.exit(2);
}

const hex = (b) => Buffer.from(b).toString('hex');

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  const wallet = new bepqs.userWallet();
  await wallet.fromBuffer(Buffer.from(doc.buffer, 'base64'));
  await wallet.unlock(doc.password);

  // Same names in the same order: keys.js re-saves the list in that order.
  const names = Object.keys(wallet.keys.list);
  const expected = doc.keys.map((k) => k.name);
  if (JSON.stringify(names) !== JSON.stringify(expected)) {
    throw new Error(`key list ${JSON.stringify(names)} != Dart ${JSON.stringify(expected)}`);
  }
  let publics = 0;
  for (const k of doc.keys) {
    const key = wallet.keys.list[k.name];
    if (key.config.version !== k.version) throw new Error(`${k.name}: version ${key.config.version} != ${k.version}`);
    if ((key.revoked === true) !== k.revoked) throw new Error(`${k.name}: revoked ${key.revoked} != ${k.revoked}`);
    if (k.public) {
      if (hex(await key.toBuffer()) !== k.public) throw new Error(`${k.name}: public key differs`);
      publics++;
    }
  }
  console.log(`OK: Node read all ${doc.keys.length} keys of the Dart list and matched ${publics} public keys`);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
