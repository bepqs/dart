#!/usr/bin/env node
/**
 * Write test/vectors/key-secrets-node-1.3.2.json from bepqs 1.3.2: the secret
 * (getSecret) of a key unlocked from its full name and an IRV, for every
 * version in keysWalletVersions. A Kipmi ID voucher carries exactly these.
 *
 * Fixed inputs:
 *   irv   = the 64 bytes 0x00 .. 0x3f
 *   names = hyperproofK<version>://<domain>:0 for the domains pods1-dev,
 *           example.org and three non-ASCII ones: café, clé-日本-🔑 and
 *           pods1-deɶ (whose last character's low byte is the "v" of
 *           pods1-dev). The JS hashes names as UTF-8.
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');
const config = require('bepqs/lib/config.js');

const out = path.join(__dirname, '../../test/vectors/key-secrets-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const irv = Buffer.from([...Array(64).keys()]);
  const versions = Object.keys(config.keysWalletVersions).map(Number).sort((a, b) => a - b);
  const vectors = [];
  for (const version of versions) {
    for (const domain of ['pods1-dev', 'example.org', 'café', 'clé-日本-🔑', 'pods1-deɶ']) {
      const name = `hyperproofK${version}://${domain}:0`;
      const key = new bepqs.hybridKey();
      await key.unlock(name, irv, version);
      vectors.push({ version, name, secret: hex(await key.getSecret()) });
    }
  }

  fs.writeFileSync(out, JSON.stringify({ bepqs: pkg.version, irv: hex(irv), vectors }, null, 2) + '\n');
  console.log('wrote', path.relative(process.cwd(), out), '(' + vectors.length + ' vectors)');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
