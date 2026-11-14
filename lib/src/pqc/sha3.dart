import 'dart:typed_data';

import 'package:pointycastle/digests/sha3.dart';
import 'package:pointycastle/digests/shake.dart';

/// SHA3-256 (FIPS 202).
Uint8List sha3_256(Uint8List data) => _sha3(256, data);

/// SHA3-512 (FIPS 202).
Uint8List sha3_512(Uint8List data) => _sha3(512, data);

Uint8List _sha3(int bits, Uint8List data) {
  final digest = SHA3Digest(bits);
  digest.update(data, 0, data.length);
  final out = Uint8List(bits >> 3);
  digest.doFinal(out, 0);
  return out;
}

/// SHA3-512 over the concatenation of [parts], without an intermediate copy
/// when there is more than one chunk.
Uint8List sha3_512Parts(List<Uint8List> parts) {
  final digest = SHA3Digest(512);
  for (final part in parts) {
    digest.update(part, 0, part.length);
  }
  final out = Uint8List(64);
  digest.doFinal(out, 0);
  return out;
}

/// SHAKE128 squeezed to exactly [outLen] bytes.
Uint8List shake128(Uint8List data, int outLen) => _shake(128, data, outLen);

/// SHAKE256 squeezed to exactly [outLen] bytes.
Uint8List shake256(Uint8List data, int outLen) => _shake(256, data, outLen);

Uint8List _shake(int bits, Uint8List data, int outLen) {
  final digest = SHAKEDigest(bits);
  digest.update(data, 0, data.length);
  final out = Uint8List(outLen);
  digest.doOutput(out, 0, outLen);
  return out;
}

/// SHAKE256(key || nonce), [nonce] encoded as a single byte. ML-KEM PRF.
Uint8List shake256Byte(Uint8List key, int nonce, int outLen) {
  final digest = SHAKEDigest(256);
  digest.update(key, 0, key.length);
  final byte = Uint8List(1)..[0] = nonce & 0xff;
  digest.update(byte, 0, 1);
  final out = Uint8List(outLen);
  digest.doOutput(out, 0, outLen);
  return out;
}

/// SHAKE256 over the concatenation of [parts].
Uint8List shake256Parts(List<Uint8List> parts, int outLen) {
  final digest = SHAKEDigest(256);
  for (final part in parts) {
    digest.update(part, 0, part.length);
  }
  final out = Uint8List(outLen);
  digest.doOutput(out, 0, outLen);
  return out;
}

/// Incremental SHAKE XOF used by ML-KEM and ML-DSA matrix expansion.
///
/// [get] starts a fresh sponge on `seed || x || y` and returns a function that
/// squeezes the next [blockLen] bytes on every call. The two index bytes are
/// reduced mod 256, matching the FIPS XOF domain separation.
class ShakeXof {
  final Uint8List seed;
  final int bitLength;
  final int blockLen;

  ShakeXof(Uint8List seed, this.bitLength, [int? blockLen])
      : seed = Uint8List.fromList(seed),
        blockLen = blockLen ?? (bitLength == 128 ? 168 : 136);

  /// Absorb `seed || x || y` and return a pull function for the XOF stream.
  Uint8List Function() get(int x, int y) {
    final input = Uint8List(seed.length + 2);
    input.setAll(0, seed);
    input[seed.length] = x & 0xff;
    input[seed.length + 1] = y & 0xff;
    final digest = SHAKEDigest(bitLength);
    digest.update(input, 0, input.length);
    return () {
      final out = Uint8List(blockLen);
      digest.doOutput(out, 0, blockLen);
      return out;
    };
  }
}

/// Constant-time byte compare. Length is public; a mismatch returns immediately.
bool equalBytes(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

void ensureLength(Uint8List bytes, int length, String what) {
  if (bytes.length != length) {
    throw ArgumentError('$what: expected $length bytes, got ${bytes.length}');
  }
}
