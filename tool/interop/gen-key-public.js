#!/usr/bin/env node
/**
 * Write test/vectors/key-public-node-1.3.2.json from bepqs 1.3.2: what
 * keys.getPublic() publishes (a KEY_PUBLIC message: keys that are not
 * revoked, highest priority first, one group's or all), for
 * test/key_public_test.dart. Kipmi ID's web sends getPublic(fab.id) at
 * sign-up, which after its lock and unlock publishes every key (see
 * Keys.getPublic).
 *
 * Fixed inputs:
 *   irv  = the 64 bytes 0x00 .. 0x3f
 *   keys, in this order: svc-a K20, svc-a K22, svc-b K21 (revoked), svc-b K23,
 *        svc-a K21 at position 1, svc-c K20 (same priority as svc-a K20: the
 *        JS sort is stable, so svc-a's comes first)
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');

const out = path.join(__dirname, '../../test/vectors/key-public-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');

const PLAN = [
  ['svc-a', 20, 0, false],
  ['svc-a', 22, 0, false],
  ['svc-b', 21, 0, true],
  ['svc-b', 23, 0, false],
  ['svc-a', 21, 1, false],
  ['svc-c', 20, 0, false],
];

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const wallet = new bepqs.userWallet();
  await wallet.create(11);
  wallet.irv = Buffer.from([...Array(64).keys()]);
  for (const [name, version, position, revoked] of PLAN) {
    const key = await wallet.keys.unlock(name, version, position);
    key.revoked = revoked;
  }

  const doc = {
    bepqs: pkg.version,
    irv: hex(wallet.irv),
    plan: PLAN.map(([name, version, position, revoked]) => ({ name, version, position, revoked })),
    all: hex(await wallet.keys.getPublic()),
    groups: {
      'svc-a': hex(await wallet.keys.getPublic('svc-a')),
      'svc-b': hex(await wallet.keys.getPublic('svc-b')),
      none: hex(await wallet.keys.getPublic('none')),
    },
  };
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n');
  console.log('wrote', out);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
