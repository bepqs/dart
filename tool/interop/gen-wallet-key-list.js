#!/usr/bin/env node
/**
 * Write test/vectors/wallet-key-list-node-1.3.2.json from bepqs 1.3.2: a
 * password-protected user wallet whose key list keys.js wrote, with the
 * public export of every key, for test/wallet_key_list_test.dart.
 *
 * The list has the world keys in _wk (K12 and K22, which every web wallet
 * gets from the webdriver's createUser), a service's K10 and K22, a revoked
 * key at position 2, and a non-ASCII name.
 *
 * The wallet is random, so each run writes a different, equally valid vector.
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');

const out = path.join(__dirname, '../../test/vectors/wallet-key-list-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');
const b64 = (b) => Buffer.from(b).toString('base64');

const PASSWORD = 'Correct-Horse-7k!';

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const wallet = new bepqs.userWallet();
  await wallet.create(11);
  await wallet.addPassword(PASSWORD);
  await wallet.keys.generateWorldKeys();
  await wallet.keys.unlock('pods1-dev', 10);
  await wallet.keys.unlock('pods1-dev', 22);
  const revoked = await wallet.keys.unlock('main', 21, 2);
  revoked.revoked = true;
  await wallet.keys.unlock('café', 20);
  await wallet.save();

  const keys = [];
  for (const [name, key] of Object.entries(wallet.keys.list)) {
    keys.push({ name, version: key.config.version, revoked: key.revoked === true, public: hex(await key.toBuffer()) });
  }

  const doc = { bepqs: pkg.version, password: PASSWORD, irv: hex(wallet.irv), buffer: b64(await wallet.toBuffer()), keys };
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n');
  console.log('wrote', out, keys.length, 'keys');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
