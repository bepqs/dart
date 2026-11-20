#!/usr/bin/env node
/**
 * Write test/vectors/wallet-keys-node-1.3.2.json from bepqs 1.3.2: wallets
 * whose key list the JS library wrote, with their IRV, for Keys.fromWalletKeys.
 *
 *   - a user wallet and a machine wallet, each saved with a list that has
 *     several versions, positions other than 0 and revoked keys;
 *   - a user wallet saved with no keys: the empty list keys.js writes (iv and
 *     auth set, no cipher).
 *
 * The wallets are random, so each run writes different, equally valid vectors.
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');

const out = path.join(__dirname, '../../test/vectors/wallet-keys-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');
const b64 = (b) => Buffer.from(b).toString('base64');

// name, version, position, revoked
const PLAN = [
  ['main', 22, 0, false],
  ['main', 10, 0, true],
  ['_wk', 12, 1, false],
  ['_wk', 12, 3, true],
  ['pods1-dev', 10, 0, false],
  ['pods1-dev', 22, 0, false],
];

async function addKeys(wallet) {
  const keys = [];
  for (const [name, version, position, revoked] of PLAN) {
    const key = await wallet.keys.unlock(name, version, position);
    key.revoked = revoked;
    keys.push({ name: key.keyName, version, revoked });
  }
  return keys;
}

async function vector(kind, wallet, keys) {
  return { kind, version: wallet.config.version, irv: hex(wallet.irv), buffer: b64(await wallet.toBuffer()), keys };
}

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const user = new bepqs.userWallet();
  await user.create();
  const userKeys = await addKeys(user);
  await user.save();

  const machine = new bepqs.machineWallet();
  await machine.create();
  const machineKeys = await addKeys(machine);
  await machine.save(Buffer.alloc(64, 7));

  const empty = new bepqs.userWallet();
  await empty.create();
  await empty.save();

  const wallets = [
    await vector('user', user, userKeys),
    await vector('machine', machine, machineKeys),
    await vector('user', empty, []),
  ];
  fs.writeFileSync(out, JSON.stringify({ bepqs: pkg.version, wallets }, null, 2) + '\n');
  console.log('wrote', path.relative(process.cwd(), out), '(' + wallets.length + ' wallets)');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
