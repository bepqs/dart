# Ed448 (vendored)

`ed448.dart` and `src/format.dart` from
[flutter_ed448](https://pub.dev/packages/flutter_ed448) 0.2.1, under its
BSD 3-Clause licence (LICENSE). Pure Dart, RFC 8032 Ed448 with an empty
context, as `@noble/curves` in the JS library.

Changes from upstream:

- SHAKE256 comes from this library's `lib/src/pqc/sha3.dart`. Upstream's
  own `sha3.dart` is not copied.
- In `_recoverX` (`ed448.dart`), upstream tests `x2 == 0` with a BigInt
  against an int, which is never true. So the RFC 8032 5.2.3 rejection of
  x = 0 with x_0 = 1 never ran, and the two non-canonical encodings of the
  small-order points (y = 1 and y = p - 1 with the sign bit set, which
  `isTorsionPointEncoding` does not list) decoded. Here it is
  `x2 % p == BigInt.zero`, as RFC 8032 asks. Worth an upstream issue.
- The unused `secretToPublicFromScalar`, `signWithScalar` and
  `signWithScalarAndPublic` are removed, and the curve constants `p`, `d`
  and `q` are `final`.

`test/curve448_rfc_test.dart` checks the RFC 8032 section 7.4 vectors (the
ones without a context, as `ed448.js` signs) and `test/curve448_interop_test.dart`
checks against `@noble/curves`.

Verification here is RFC 8032 strict, so it is stricter than the JS
library's. `ed448.js` calls `@noble/curves`' `ed448.verify` with its default
`zip215: true`, which (checked with @noble/curves 1.9.7):

- decodes y up to 2^455 and hashes R and A re-encoded canonically, so a
  signature whose R, or a public key, is re-encoded as y + p still
  verifies: anyone can re-encode an honest signature this way without the
  key. This code hashes R and A as given, as RFC 8032 does, so such a
  signature fails here (`test/curve448_rfc_test.dart`), and it refuses
  y >= p when decoding;
- accepts small-order public keys, including the two x = 0 encodings above,
  for which the all-zero signature verifies;
- checks the cofactored equation [4]([S]B - R - [k]A) = 0, where this code
  checks [S]B = R + [k]A and refuses small-order encodings of R and A.

With `zip215: false` noble refuses the y + p encodings and small-order public
keys too, but it still checks the cofactored equation, so a crafted signature
whose R has a small-order part can verify there and not here. Honest
signatures verify the same way in all three.

Vendored rather than depended on: the package requires pointycastle ^4,
while apps using this library may pin pointycastle ^3 (dmrtd does). Only
these two files are needed, and besides `dart:` they import only the
library's SHA-3.

BigInt arithmetic (point multiplication, scalar reduction) is not
constant-time, as for X448. It runs on secret data whenever a key of
version 10 to 13 is derived, and at each Ed448 signature such a key makes
(HybridKey.sign, a signed Block). `Keys.unlockList` derives every key a
wallet lists, as the JS library does, and every wallet Kipmi ID makes
lists version 12 world keys, so the derivation runs at each unlock of such
a wallet.
