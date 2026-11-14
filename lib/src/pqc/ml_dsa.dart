import 'dart:typed_data';

import 'package:pointycastle/api.dart';
import 'package:pointycastle/digests/sha224.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/digests/sha3.dart';
import 'package:pointycastle/digests/sha384.dart';
import 'package:pointycastle/digests/sha512.dart';
import 'package:pointycastle/digests/sha512t.dart';
import 'package:pointycastle/digests/shake.dart';

import 'ntt.dart';
import 'sha3.dart';

/// ML-DSA-65 key pair. Sizes match FIPS 204: pk 1952, sk 4032.
class MlDsa65KeyPair {
  final Uint8List publicKey;
  final Uint8List secretKey;

  MlDsa65KeyPair(this.publicKey, this.secretKey);
}

/// ML-DSA-65 (FIPS 204).
///
/// [keygen] is KeyGen_internal(ξ), ξ a 32-byte seed.
/// [sign] is the external Sign: it builds
/// `M' = 0x00 || len(ctx) || ctx || message` and calls Sign_internal.
/// [rnd] is the 32-byte hedged seed. Node bepqs 1.3.2 calls noble as
/// `ml_dsa65.sign(sk, msg)` with no context and no randomness, and noble
/// then uses 32 zero bytes. Omitting [rnd] does the same, so HybridKey
/// signatures are deterministic and match Node.
/// [signInternal] / [verifyInternal] skip the `M'` wrapping for ACVP tests
/// that exercise Sign_internal / Verify_internal directly.
class MlDsa65 {
  static const int n = 256;
  static const int q = 8380417;
  static const int k = 6;
  static const int l = 5;
  static const int d = 13;
  static const int gamma1 = 1 << 19;
  static const int gamma2 = (q - 1) ~/ 32; // 261888
  static const int tau = 49;
  static const int eta = 4;
  static const int omega = 55;
  static const int beta = tau * eta; // 196
  static const int cTildeBytes = 48;
  static const int crhBytes = 64;
  static const int trBytes = 64;

  static const int publicKeySize = 1952;
  static const int secretKeySize = 4032;
  static const int signatureSize = 3309;

  static final CrystalNtt _ntt = CrystalNtt(
    n: n,
    q: q,
    f: 8347681, // 256^{-1} mod q
    rootOfUnity: 1753,
    brvBits: 8,
    isKyber: false,
  );

  static final BitsCoder _etaCoder = bitPack(4, encodeCoef: _etaEncode, decodeCoef: _etaDecode);
  static final BitsCoder _t0Coder = bitPack(13, encodeCoef: _t0Map, decodeCoef: _t0Map);
  static final BitsCoder _t1Coder = bitPack(10);
  static final BitsCoder _zCoder = bitPack(20, encodeCoef: _zMap, decodeCoef: _zMap);
  static final BitsCoder _w1Coder = bitPack(4);

  static const int _zBytes = 640; // 20 * 32
  static const int _hintBytes = omega + k; // 61

  static int _mod(int a, [int? modulo]) => _ntt.mod(a, modulo);
  static int _smod(int a, [int? modulo]) => _ntt.smod(a, modulo);

  static int _etaEncode(int value) {
    if (value < -eta || value > eta) {
      throw ArgumentError('ML-DSA-65: coefficient $value outside [-$eta, $eta]');
    }
    return eta - value;
  }

  static int _etaDecode(int bits) {
    final value = eta - bits;
    if (value < -eta || value > eta) {
      throw ArgumentError('ML-DSA-65: decoded coefficient $value outside [-$eta, $eta]');
    }
    return value;
  }

  static int _t0Map(int value) => (1 << (d - 1)) - value;

  static int _zMap(int value) => _smod(gamma1 - value);

  static MlDsa65KeyPair keygen(Uint8List seed) {
    ensureLength(seed, 32, 'ML-DSA-65 keygen seed');
    final expandedIn = Uint8List(34);
    expandedIn.setAll(0, seed);
    expandedIn[32] = k;
    expandedIn[33] = l;
    final expanded = shake256(expandedIn, 128);
    final rho = Uint8List.sublistView(expanded, 0, 32);
    final rhoPrime = Uint8List.sublistView(expanded, 32, 96);
    final kSeed = Uint8List.sublistView(expanded, 96, 128);

    final xofPrime = ShakeXof(rhoPrime, 256);
    final s1 = <Int32List>[];
    for (var i = 0; i < l; i++) {
      s1.add(_rejBounded(xofPrime.get(i & 0xff, (i >> 8) & 0xff)));
    }
    final s2 = <Int32List>[];
    for (var i = l; i < l + k; i++) {
      s2.add(_rejBounded(xofPrime.get(i & 0xff, (i >> 8) & 0xff)));
    }

    final s1Hat = [for (final poly in s1) _ntt.nttCopy(poly)];
    final xof = ShakeXof(rho, 128);
    final t0 = <Int32List>[];
    final t1 = <Int32List>[];
    final t = Int32List(n);
    for (var i = 0; i < k; i++) {
      t.fillRange(0, n, 0);
      for (var j = 0; j < l; j++) {
        final aij = _rejNtt(xof.get(j, i));
        polyAdd(t, _multiplyNtt(aij, s1Hat[j]), _mod);
      }
      _ntt.invNtt(t);
      polyAdd(t, s2[i], _mod);
      final rounded = _power2Round(t);
      t0.add(rounded.r0);
      t1.add(rounded.r1);
    }

    final publicKey = Uint8List(publicKeySize);
    publicKey.setAll(0, rho);
    publicKey.setAll(32, encodeVec(t1, _t1Coder));
    final tr = shake256(publicKey, trBytes);

    final secretKey = Uint8List(secretKeySize);
    var pos = 0;
    secretKey.setAll(pos, rho);
    pos += 32;
    secretKey.setAll(pos, kSeed);
    pos += 32;
    secretKey.setAll(pos, tr);
    pos += trBytes;
    final s1Bytes = encodeVec(s1, _etaCoder);
    secretKey.setAll(pos, s1Bytes);
    pos += s1Bytes.length;
    final s2Bytes = encodeVec(s2, _etaCoder);
    secretKey.setAll(pos, s2Bytes);
    pos += s2Bytes.length;
    secretKey.setAll(pos, encodeVec(t0, _t0Coder));
    return MlDsa65KeyPair(Uint8List.fromList(publicKey), secretKey);
  }

  /// External Sign. [ctx] defaults to empty. [rnd] defaults to 32 zero bytes,
  /// matching noble `ml_dsa65.sign(sk, msg)` (deterministic, empty context).
  ///
  /// [preHash] selects HashML-DSA: `M'` is `0x01 || |ctx| || ctx || OID || PH(M)`.
  /// `null` and `'none'` stay pure ML-DSA (`0x00` prefix).
  static Uint8List sign(
    Uint8List message,
    Uint8List secretKey, {
    Uint8List? ctx,
    Uint8List? rnd,
    String? preHash,
  }) {
    final context = ctx ?? Uint8List(0);
    if (context.length > 255) {
      throw ArgumentError('ML-DSA-65: context longer than 255 bytes');
    }
    final randomness = rnd ?? Uint8List(32);
    ensureLength(randomness, 32, 'ML-DSA-65 sign randomness');
    return signInternal(secretKey, _formatExternal(message, context, preHash), randomness);
  }

  /// External Verify. [ctx] defaults to empty. [preHash] matches [sign].
  static bool verify(
    Uint8List message,
    Uint8List signature,
    Uint8List publicKey, {
    Uint8List? ctx,
    String? preHash,
  }) {
    final context = ctx ?? Uint8List(0);
    if (context.length > 255) return false;
    try {
      final formatted = _formatExternal(message, context, preHash);
      return verifyInternal(publicKey, formatted, signature);
    } catch (_) {
      return false;
    }
  }

  /// Sign_internal(sk, M, rnd). [message] is used as M, with no context prefix.
  ///
  /// [mu], when set, is the 64-byte external μ (ACVP externalMu). [message]
  /// is not hashed in that case.
  static Uint8List signInternal(
    Uint8List secretKey,
    Uint8List message,
    Uint8List rnd, {
    Uint8List? mu,
  }) {
    ensureLength(secretKey, secretKeySize, 'ML-DSA-65 secret key');
    ensureLength(rnd, 32, 'ML-DSA-65 sign randomness');
    if (mu != null) ensureLength(mu, crhBytes, 'ML-DSA-65 mu');
    final decoded = _decodeSecret(secretKey);
    final rho = decoded.rho;
    final kSeed = decoded.kSeed;
    final tr = decoded.tr;
    final s1 = decoded.s1;
    final s2 = decoded.s2;
    final t0 = decoded.t0;

    final matrix = <List<Int32List>>[];
    final xof = ShakeXof(rho, 128);
    for (var i = 0; i < k; i++) {
      final row = <Int32List>[];
      for (var j = 0; j < l; j++) {
        row.add(_rejNtt(xof.get(j, i)));
      }
      matrix.add(row);
    }
    for (final poly in s1) {
      _ntt.ntt(poly);
    }
    for (final poly in s2) {
      _ntt.ntt(poly);
    }
    for (final poly in t0) {
      _ntt.ntt(poly);
    }

    final muValue = mu ?? shake256Parts([tr, message], crhBytes);
    final rhoPrime = shake256Parts([kSeed, rnd, muValue], crhBytes);
    final maskXof = ShakeXof(rhoPrime, 256, _zCoder.bytesLen);

    var kappa = 0;
    while (true) {
      final y = <Int32List>[];
      for (var i = 0; i < l; i++, kappa++) {
        final block = maskXof.get(kappa & 0xff, (kappa >> 8) & 0xff)();
        y.add(_zCoder.decode(block));
      }
      final zHat = [for (final poly in y) _ntt.nttCopy(poly)];
      final w = <Int32List>[];
      for (var i = 0; i < k; i++) {
        final wi = Int32List(n);
        for (var j = 0; j < l; j++) {
          polyAdd(wi, _multiplyNtt(matrix[i][j], zHat[j]), _mod);
        }
        _ntt.invNtt(wi);
        w.add(wi);
      }
      final w1 = <Int32List>[];
      for (final wi in w) {
        final high = Int32List(n);
        for (var t = 0; t < n; t++) {
          high[t] = _highBits(wi[t]);
        }
        w1.add(high);
      }
      final cTilde = shake256Parts([muValue, encodeVec(w1, _w1Coder)], cTildeBytes);
      final cHat = _sampleInBall(cTilde);
      _ntt.ntt(cHat);

      final z = <Int32List>[];
      var reject = false;
      for (var i = 0; i < l; i++) {
        final cs1 = _multiplyNtt(s1[i], cHat);
        _ntt.invNtt(cs1);
        polyAdd(cs1, y[i], _mod);
        if (_chkNorm(cs1, gamma1 - beta)) reject = true;
        z.add(cs1);
      }
      if (reject) continue;

      final hints = <Int32List>[];
      var ones = 0;
      for (var i = 0; i < k; i++) {
        final cs2 = _multiplyNtt(s2[i], cHat);
        _ntt.invNtt(cs2);
        final r0 = Int32List.fromList(w[i]);
        polySub(r0, cs2, _mod);
        for (var t = 0; t < n; t++) {
          r0[t] = _lowBits(r0[t]);
        }
        if (_chkNorm(r0, gamma2 - beta)) {
          reject = true;
          break;
        }
        final ct0 = _multiplyNtt(t0[i], cHat);
        _ntt.invNtt(ct0);
        if (_chkNorm(ct0, gamma2)) {
          reject = true;
          break;
        }
        polyAdd(r0, ct0, _mod);
        final hint = _makeHintPoly(r0, w1[i]);
        hints.add(hint.poly);
        ones += hint.ones;
      }
      if (reject || ones > omega) continue;

      final signature = Uint8List(signatureSize);
      var pos = 0;
      signature.setAll(pos, cTilde);
      pos += cTildeBytes;
      final zBytes = encodeVec(z, _zCoder);
      signature.setAll(pos, zBytes);
      pos += zBytes.length;
      signature.setAll(pos, _encodeHint(hints));
      return signature;
    }
  }

  /// Verify_internal(pk, M, σ). Returns false on any malformed input.
  ///
  /// [mu], when set, is the 64-byte external μ and replaces `H(tr || M)`.
  static bool verifyInternal(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? mu,
  }) {
    if (publicKey.length != publicKeySize || signature.length != signatureSize) {
      return false;
    }
    if (mu != null && mu.length != crhBytes) return false;
    final rho = Uint8List.sublistView(publicKey, 0, 32);
    final t1 = decodeVec(Uint8List.sublistView(publicKey, 32), _t1Coder, k);
    final tr = shake256(publicKey, trBytes);
    final decoded = _decodeSignature(signature);
    if (decoded == null) return false;
    final cTilde = decoded.cTilde;
    final z = decoded.z;
    final hints = decoded.hints;
    for (final poly in z) {
      if (_chkNorm(poly, gamma1 - beta)) return false;
    }

    final muValue = mu ?? shake256Parts([tr, message], crhBytes);
    final c = _sampleInBall(cTilde);
    _ntt.ntt(c);
    final zNtt = [for (final poly in z) _ntt.nttCopy(poly)];

    final w1 = <Int32List>[];
    final xof = ShakeXof(rho, 128);
    for (var i = 0; i < k; i++) {
      final t1Shift = Int32List.fromList(t1[i]);
      for (var t = 0; t < n; t++) {
        t1Shift[t] <<= d;
      }
      _ntt.ntt(t1Shift);
      final ct = _multiplyNtt(t1Shift, c);
      final az = Int32List(n);
      for (var j = 0; j < l; j++) {
        final aij = _rejNtt(xof.get(j, i));
        polyAdd(az, _multiplyNtt(aij, zNtt[j]), _mod);
      }
      polySub(az, ct, _mod);
      _ntt.invNtt(az);
      for (var t = 0; t < n; t++) {
        az[t] = _useHint(hints[i][t], az[t]);
      }
      w1.add(az);
    }

    final c2 = shake256Parts([muValue, encodeVec(w1, _w1Coder)], cTildeBytes);
    for (final hint in hints) {
      var sum = 0;
      for (var t = 0; t < n; t++) {
        sum += hint[t];
      }
      if (sum > omega) return false;
    }
    for (final poly in z) {
      if (_chkNorm(poly, gamma1 - beta)) return false;
    }
    return equalBytes(cTilde, c2);
  }

  static const Map<String, String> _oidHex = {
    'SHA2-224': '0609608648016503040204',
    'SHA2-256': '0609608648016503040201',
    'SHA2-384': '0609608648016503040202',
    'SHA2-512': '0609608648016503040203',
    'SHA2-512/224': '0609608648016503040205',
    'SHA2-512/256': '0609608648016503040206',
    'SHA3-224': '0609608648016503040207',
    'SHA3-256': '0609608648016503040208',
    'SHA3-384': '0609608648016503040209',
    'SHA3-512': '060960864801650304020a',
    'SHAKE-128': '060960864801650304020b',
    'SHAKE-256': '060960864801650304020c',
  };

  static Uint8List _hexBytes(String hex) {
    final out = Uint8List(hex.length >> 1);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  static Uint8List _digestOf(Digest digest, Uint8List message) {
    digest.update(message, 0, message.length);
    final out = Uint8List(digest.digestSize);
    digest.doFinal(out, 0);
    return out;
  }

  /// FIPS 204 pre-hash. SHAKE128 is squeezed to 32 bytes and SHAKE256 to 64.
  static Uint8List _prehash(String hashAlg, Uint8List message) {
    switch (hashAlg) {
      case 'SHA2-224':
        return _digestOf(SHA224Digest(), message);
      case 'SHA2-256':
        return _digestOf(SHA256Digest(), message);
      case 'SHA2-384':
        return _digestOf(SHA384Digest(), message);
      case 'SHA2-512':
        return _digestOf(SHA512Digest(), message);
      case 'SHA2-512/224':
        return _digestOf(SHA512tDigest(28), message);
      case 'SHA2-512/256':
        return _digestOf(SHA512tDigest(32), message);
      case 'SHA3-224':
        return _digestOf(SHA3Digest(224), message);
      case 'SHA3-256':
        return sha3_256(message);
      case 'SHA3-384':
        return _digestOf(SHA3Digest(384), message);
      case 'SHA3-512':
        return sha3_512(message);
      case 'SHAKE-128':
        return shake128(message, 32);
      case 'SHAKE-256':
        return shake256(message, 64);
      default:
        throw ArgumentError('ML-DSA-65: unsupported pre-hash $hashAlg');
    }
  }

  static Uint8List _formatExternal(Uint8List message, Uint8List ctx, String? preHash) {
    if (preHash == null || preHash == 'none' || preHash == 'pure') {
      return _externalMessage(message, ctx);
    }
    final oidHex = _oidHex[preHash];
    if (oidHex == null) {
      throw ArgumentError('ML-DSA-65: unsupported pre-hash $preHash');
    }
    final oid = _hexBytes(oidHex);
    final ph = _prehash(preHash, message);
    final out = Uint8List(2 + ctx.length + oid.length + ph.length);
    out[0] = 1;
    out[1] = ctx.length;
    out.setAll(2, ctx);
    var pos = 2 + ctx.length;
    out.setAll(pos, oid);
    pos += oid.length;
    out.setAll(pos, ph);
    return out;
  }

  static Uint8List _externalMessage(Uint8List message, Uint8List ctx) {
    final out = Uint8List(2 + ctx.length + message.length);
    out[0] = 0;
    out[1] = ctx.length;
    out.setAll(2, ctx);
    out.setAll(2 + ctx.length, message);
    return out;
  }

  static int? _coefFromNibble(int nibble) => nibble < 9 ? eta - nibble : null;

  static Int32List _rejBounded(Uint8List Function() xof) {
    final r = Int32List(n);
    var j = 0;
    while (j < n) {
      final b = xof();
      for (var i = 0; j < n && i < b.length; i++) {
        final d1 = _coefFromNibble(b[i] & 0x0f);
        final d2 = _coefFromNibble((b[i] >> 4) & 0x0f);
        if (d1 != null) r[j++] = d1;
        if (j < n && d2 != null) r[j++] = d2;
      }
    }
    return r;
  }

  static Int32List _rejNtt(Uint8List Function() xof) {
    final r = Int32List(n);
    var j = 0;
    while (j < n) {
      final b = xof();
      if (b.length % 3 != 0) {
        throw StateError('ML-DSA-65: XOF block is not a multiple of 3 bytes');
      }
      for (var i = 0; j < n && i + 3 <= b.length; i += 3) {
        final t = (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)) & 0x7fffff;
        if (t < q) r[j++] = t;
      }
    }
    return r;
  }

  /// Challenge polynomial of weight τ with coefficients in {-1, 0, 1}.
  static Int32List _sampleInBall(Uint8List seed) {
    final shake = SHAKEDigest(256)..update(seed, 0, seed.length);
    final signs = Uint8List(8);
    shake.doOutput(signs, 0, 8);
    final pre = Int32List(n);
    var maskPos = 0;
    var maskBit = 0;
    final one = Uint8List(1);
    for (var i = n - tau; i < n; i++) {
      var b = i + 1;
      while (b > i) {
        shake.doOutput(one, 0, 1);
        b = one[0];
      }
      pre[i] = pre[b];
      final bit = (signs[maskPos] >> maskBit) & 1;
      maskBit++;
      if (maskBit >= 8) {
        maskPos++;
        maskBit = 0;
      }
      pre[b] = 1 - (bit << 1);
    }
    return pre;
  }

  static ({Int32List r0, Int32List r1}) _power2Round(Int32List poly) {
    final r0 = Int32List(n);
    final r1 = Int32List(n);
    final mod = 1 << d;
    for (var i = 0; i < n; i++) {
      final plus = _mod(poly[i]);
      final low = _smod(plus, mod);
      r0[i] = low;
      r1[i] = (plus - low) ~/ mod;
    }
    return (r0: r0, r1: r1);
  }

  static ({int r1, int r0}) _decompose(int r) {
    final plus = _mod(r);
    final low = _smod(plus, 2 * gamma2);
    if (plus - low == q - 1) return (r1: 0, r0: low - 1);
    return (r1: (plus - low) ~/ (2 * gamma2), r0: low);
  }

  static int _highBits(int r) => _decompose(r).r1;
  static int _lowBits(int r) => _decompose(r).r0;

  /// Dilithium / FIPS 204 hint on the canonical representative [z] ∈ [0, q).
  static int _makeHint(int z, int r) {
    if (z <= gamma2 || z > q - gamma2 || (z == q - gamma2 && r == 0)) return 0;
    return 1;
  }

  static ({Int32List poly, int ones}) _makeHintPoly(Int32List low, Int32List high) {
    final out = Int32List(n);
    var ones = 0;
    for (var i = 0; i < n; i++) {
      final bit = _makeHint(low[i], high[i]);
      out[i] = bit;
      ones += bit;
    }
    return (poly: out, ones: ones);
  }

  static int _useHint(int hint, int r) {
    final m = (q - 1) ~/ (2 * gamma2);
    final parts = _decompose(r);
    if (hint == 1) {
      return parts.r0 > 0 ? _mod(parts.r1 + 1, m) : _mod(parts.r1 - 1, m);
    }
    return parts.r1;
  }

  /// True when some centered coefficient has absolute value `≥ bound`.
  static bool _chkNorm(Int32List poly, int bound) {
    var bad = 0;
    for (var i = 0; i < n; i++) {
      final value = _smod(poly[i]).abs();
      if (value >= bound) bad = 1;
    }
    return bad != 0;
  }

  static Int32List _multiplyNtt(Int32List a, Int32List b) {
    final c = Int32List(n);
    for (var i = 0; i < n; i++) {
      c[i] = _mod(a[i] * b[i]);
    }
    return c;
  }

  static _Secret _decodeSecret(Uint8List sk) {
    var pos = 0;
    Uint8List take(int len) {
      final out = Uint8List.sublistView(sk, pos, pos + len);
      pos += len;
      return out;
    }

    final rho = take(32);
    final kSeed = take(32);
    final tr = take(trBytes);
    final s1 = decodeVec(take(_etaCoder.bytesLen * l), _etaCoder, l);
    final s2 = decodeVec(take(_etaCoder.bytesLen * k), _etaCoder, k);
    final t0 = decodeVec(take(_t0Coder.bytesLen * k), _t0Coder, k);
    return _Secret(rho, kSeed, tr, s1, s2, t0);
  }

  static Uint8List _encodeHint(List<Int32List> hints) {
    final out = Uint8List(_hintBytes);
    var index = 0;
    for (var i = 0; i < k; i++) {
      for (var j = 0; j < n; j++) {
        if (hints[i][j] != 0) out[index++] = j;
      }
      out[omega + i] = index;
    }
    return out;
  }

  static ({Uint8List cTilde, List<Int32List> z, List<Int32List> hints})? _decodeSignature(Uint8List sig) {
    final cTilde = Uint8List.sublistView(sig, 0, cTildeBytes);
    final z = decodeVec(
      Uint8List.sublistView(sig, cTildeBytes, cTildeBytes + _zBytes * l),
      _zCoder,
      l,
    );
    final hintBytes = Uint8List.sublistView(sig, cTildeBytes + _zBytes * l);
    final hints = _decodeHint(hintBytes);
    if (hints == null) return null;
    return (cTilde: cTilde, z: z, hints: hints);
  }

  static List<Int32List>? _decodeHint(Uint8List buf) {
    if (buf.length != _hintBytes) return null;
    final hints = <Int32List>[];
    var index = 0;
    for (var i = 0; i < k; i++) {
      final poly = Int32List(n);
      final end = buf[omega + i];
      if (end < index || end > omega) return null;
      for (var j = index; j < end; j++) {
        if (j > index && buf[j] <= buf[j - 1]) return null;
        final coef = buf[j];
        if (poly[coef] != 0) return null;
        poly[coef] = 1;
      }
      index = end;
      hints.add(poly);
    }
    for (var j = index; j < omega; j++) {
      if (buf[j] != 0) return null;
    }
    return hints;
  }
}

class _Secret {
  final Uint8List rho;
  final Uint8List kSeed;
  final Uint8List tr;
  final List<Int32List> s1;
  final List<Int32List> s2;
  final List<Int32List> t0;

  _Secret(this.rho, this.kSeed, this.tr, this.s1, this.s2, this.t0);
}
