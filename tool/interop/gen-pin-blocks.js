#!/usr/bin/env node
/**
 * Write test/vectors/pin-blocks-node-1.3.2.json from bepqs 1.3.2: PIN blocks
 * made by pin.js, for test/pin_block_interop_test.dart.
 *
 * Kipmi ID's web keeps a user's recovery key this way: a pinBlock generated
 * from the recovery phrase encrypts the wallet secret. The vectors cover an
 * English and a Japanese phrase (UTF-8, ideographic spaces), a context, and
 * a block bound to a wallet's IRV.
 *
 * The salts and IVs are random, so each run writes different, equally valid
 * vectors.
 */
const fs = require('fs');
const path = require('path');
const bepqs = require('bepqs');

const out = path.join(__dirname, '../../test/vectors/pin-blocks-node-1.3.2.json');

const hex = (b) => Buffer.from(b).toString('hex');

const EN = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
const JA = 'あいこくしん　あいさつ　あいだ　あおぞら　あかちゃん　あきる　あけがた　あける　あこがれる　あさい　あさひ　あしあと';
const PLAIN = Buffer.from('the wallet secret, or any payload', 'utf8');
const IRV = Buffer.from([...Array(64).keys()].map((i) => (i * 7 + 3) & 0xff));

(async () => {
  const pkg = require('bepqs/package.json');
  if (pkg.version !== '1.3.2') {
    throw new Error('expected bepqs 1.3.2, got ' + pkg.version);
  }

  const cases = [
    { label: 'english phrase', phrase: EN },
    { label: 'japanese phrase', phrase: JA },
    { label: 'with context', phrase: EN, context: Buffer.from('rescue-context', 'utf8') },
    { label: 'bound to a wallet', phrase: EN, irv: IRV },
  ];
  const vectors = [];
  for (const c of cases) {
    const wallet = c.irv ? { irv: c.irv } : undefined;
    const pin = new bepqs.pinBlock(wallet);
    await pin.generate(c.phrase, c.context);
    const block = await pin.encrypt(PLAIN);
    vectors.push({
      label: c.label,
      phrase: c.phrase,
      context: c.context ? hex(c.context) : null,
      irv: c.irv ? hex(c.irv) : null,
      pin: hex(await pin.toBuffer()),
      private: hex(pin.private),
      block: hex(block),
    });
  }

  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify({ bepqs: pkg.version, plaintext: hex(PLAIN), vectors }, null, 1) + '\n');
  console.log('wrote', out, vectors.length, 'vectors');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
