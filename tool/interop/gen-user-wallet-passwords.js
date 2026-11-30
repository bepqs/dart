#!/usr/bin/env node
/**
 * Write test/vectors/user-wallet-passwords-node-1.3.2.json from bepqs 1.3.2:
 * user wallets with password slots made by userWallet.js, for
 * test/user_wallet_password_test.dart.
 *
 * For each user wallet version, one wallet with three slots: an ASCII
 * password, a non-ASCII password (as UTF-8) and 32 raw bytes, the way Kipmi
 * ID's web adds a passkey PRF output. The test opens each slot, checks the
 * slot ids, and refuses a wrong password.
 *
 * The wallets are random, so each run writes different, equally valid vectors.
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');
const config = require('bepqs/lib/config.js');

const out = path.join(__dirname, '../../test/vectors/user-wallet-passwords-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');
const b64 = (b) => Buffer.from(b).toString('base64');

const PASSWORDS = ['Correct-Horse-7k!', 'Pässwörd-日本-🔑'];
const PRF = Buffer.from([...Array(32).keys()].map((i) => 0x40 + i));

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const wallets = [];
  for (const version of Object.keys(config.userWalletVersions).map(Number).sort((a, b) => a - b)) {
    const wallet = new bepqs.userWallet();
    await wallet.create(version);
    const slots = [];
    for (const password of PASSWORDS) {
      const slot = await wallet.addPassword(password);
      slots.push({ password: hex(Buffer.from(password, 'utf8')), text: password, id: hex(slot.id) });
    }
    const slot = await wallet.addPassword(PRF);
    slots.push({ password: hex(PRF), id: hex(slot.id) });
    await wallet.save();
    wallets.push({ version, irv: hex(wallet.irv), buffer: b64(await wallet.toBuffer()), slots });
  }

  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify({ bepqs: pkg.version, wallets }, null, 1) + '\n');
  console.log('wrote', out, wallets.length, 'wallets');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
