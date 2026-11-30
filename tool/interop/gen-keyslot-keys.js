#!/usr/bin/env node
/**
 * Write test/vectors/keyslot-keys-node-1.3.2.json from bepqs 1.3.2: keys a
 * version 10 keyslot derives with getKey(name), an HMAC over the name. The JS
 * hashes a name as UTF-8.
 *
 * Fixed inputs:
 *   secret = the 128 bytes 0x00 .. 0x7f
 *   names  = "encryption-key", "café", "clé-日本-🔑" and "keyɶ" (whose last
 *            character's low byte is "v")
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');

const out = path.join(__dirname, '../../test/vectors/keyslot-keys-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const keyslot = new bepqs.keyslot();
  await keyslot.generate(10);
  const secret = Buffer.from([...Array(128).keys()]);
  keyslot.secret = secret;
  const vectors = [];
  for (const name of ['encryption-key', 'café', 'clé-日本-🔑', 'keyɶ']) {
    vectors.push({ name, key: hex(await keyslot.getKey(name)) });
  }

  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify({ bepqs: pkg.version, version: 10, secret: hex(secret), vectors }, null, 1) + '\n');
  console.log('wrote', out, vectors.length, 'vectors');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
