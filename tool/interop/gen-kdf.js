#!/usr/bin/env node
/**
 * Write test/vectors/kdf-node-1.3.2.json from bepqs 1.3.2: Argon2id (t=4,
 * m=128 MiB, p=4, 32 bytes) over fixed passwords and salts. Kipmi ID derives
 * a sign-in key and every wallet password slot this way.
 *
 * Fixed inputs:
 *   salts     = the 32 bytes 0x00 .. 0x1f, and the 16 bytes 0xa0 .. 0xaf
 *   passwords = UTF-8 of "Correct-Horse-7k!" and "Pässwörd-日本-🔑", and the
 *               32 bytes 0x40 .. 0x5f (a passkey PRF output is bytes)
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');

const out = path.join(__dirname, '../../test/vectors/kdf-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const salts = [Buffer.from([...Array(32).keys()]), Buffer.from([...Array(16).keys()].map((i) => 0xa0 + i))];
  const passwords = [
    Buffer.from('Correct-Horse-7k!', 'utf8'),
    Buffer.from('Pässwörd-日本-🔑', 'utf8'),
    Buffer.from([...Array(32).keys()].map((i) => 0x40 + i)),
  ];
  const vectors = [];
  for (const salt of salts) {
    for (const password of passwords) {
      const digest = await bepqs.wrapper.kdf.digest('argon2id', password, salt);
      vectors.push({ algo: 'argon2id', password: hex(password), salt: hex(salt), digest: hex(digest) });
    }
  }

  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify({ bepqs: pkg.version, vectors }, null, 1) + '\n');
  console.log('wrote', out, vectors.length, 'vectors');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
