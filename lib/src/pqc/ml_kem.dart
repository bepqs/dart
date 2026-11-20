import 'dart:typed_data';

import '../wrapper/rng.dart';
import 'ntt.dart';
import 'sha3.dart';

/// ML-KEM-768 key pair. [secretKey] is the FIPS 203 decapsulation key
/// `dkPKE || ek || H(ek) || z` (2400 bytes).
class MlKem768KeyPair {
  final Uint8List publicKey;
  final Uint8List secretKey;

  MlKem768KeyPair(this.publicKey, this.secretKey);
}

/// ML-KEM encapsulation result.
class MlKemEncapResult {
  final Uint8List cipherText;
  final Uint8List sharedSecret;

  MlKemEncapResult(this.cipherText, this.sharedSecret);
}

/// ML-KEM-768 (FIPS 203).
///
/// [keygen] is KeyGen_internal(d, z) with `seed = d || z`.
/// [encapsulate] is Encaps_internal(ek, m); [message] is the 32-byte `m`.
/// When [message] is omitted, `m` is drawn from [Rng] (`Random.secure()`).
/// [decapsulate] is Decaps with implicit rejection. Length checks and the
/// encapsulation-key modulus check (every 12-bit coefficient `< q`) follow
/// FIPS 203 §7; a failed check throws [ArgumentError]. A ciphertext of the
/// right length that does not re-encrypt never throws: it returns
/// `SHAKE256(z || c)`.
class MlKem768 {
  static const int n = 256;
  static const int q = 3329;
  static const int k = 3;
  static const int eta1 = 2;
  static const int eta2 = 2;
  static const int du = 10;
  static const int dv = 4;

  static const int publicKeySize = 1184; // 384 * k + 32
  static const int secretKeySize = 2400; // 768 * k + 96
  static const int cipherTextSize = 1088; // 32 * (du * k + dv)
  static const int sharedSecretSize = 32;
  static const int _pkeSecretSize = 1152; // 384 * k

  static final CrystalNtt _ntt = CrystalNtt(
    n: n,
    q: q,
    f: 3303, // 128^{-1} mod q
    rootOfUnity: 17,
    brvBits: 7,
    isKyber: true,
  );

  static final BitsCoder _poly12 = bitPack(12);
  static final BitsCoder _polyU = bitPack(du, encodeCoef: _compress10, decodeCoef: _decompress10);
  static final BitsCoder _polyV = bitPack(dv, encodeCoef: _compress4, decodeCoef: _decompress4);
  static final BitsCoder _poly1 = bitPack(1, encodeCoef: _compress1, decodeCoef: _decompress1);

  static int _compress(int x, int d) {
    // ((x << d) + q/2) / q, with q/2 = 1664. Matches the reference integer
    // rounding (nearest, ties upward) for every coefficient in 0..q-1.
    return ((x << d) + (q >> 1)) ~/ q;
  }

  static int _decompress(int x, int d) => (x * q + (1 << (d - 1))) >> d;

  static int _compress10(int x) => _compress(x, 10);
  static int _decompress10(int x) => _decompress(x, 10);
  static int _compress4(int x) => _compress(x, 4);
  static int _decompress4(int x) => _decompress(x, 4);
  static int _compress1(int x) => _compress(x, 1);
  static int _decompress1(int x) => _decompress(x, 1);

  static int _mod(int a) => _ntt.mod(a);

  /// `d || z`, exactly 64 bytes.
  static MlKem768KeyPair keygen(Uint8List seed) {
    ensureLength(seed, 64, 'ML-KEM-768 keygen seed');
    final d = Uint8List.sublistView(seed, 0, 32);
    final z = Uint8List.sublistView(seed, 32, 64);
    final pke = _pkeKeygen(d);
    final hash = sha3_256(pke.publicKey);
    final secretKey = Uint8List(secretKeySize);
    secretKey.setAll(0, pke.secretKey);
    secretKey.setAll(_pkeSecretSize, pke.publicKey);
    secretKey.setAll(_pkeSecretSize + publicKeySize, hash);
    secretKey.setAll(_pkeSecretSize + publicKeySize + 32, z);
    return MlKem768KeyPair(pke.publicKey, secretKey);
  }

  static MlKemEncapResult encapsulate(Uint8List publicKey, [Uint8List? message]) {
    ensureLength(publicKey, publicKeySize, 'ML-KEM-768 encapsulation key');
    final m = message ?? Rng.generate(32);
    ensureLength(m, 32, 'ML-KEM-768 encapsulation message');
    if (!_modulusOk(publicKey)) {
      throw ArgumentError('ML-KEM-768 encapsulate: encapsulation key fails the modulus check');
    }
    final kr = sha3_512Parts([m, sha3_256(publicKey)]);
    final cipherText = _pkeEncrypt(publicKey, m, Uint8List.sublistView(kr, 32, 64));
    return MlKemEncapResult(
      cipherText,
      Uint8List.fromList(Uint8List.sublistView(kr, 0, 32)),
    );
  }

  static Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey) {
    ensureLength(secretKey, secretKeySize, 'ML-KEM-768 decapsulation key');
    ensureLength(cipherText, cipherTextSize, 'ML-KEM-768 ciphertext');

    final dkPke = Uint8List.sublistView(secretKey, 0, _pkeSecretSize);
    final ek = Uint8List.sublistView(secretKey, _pkeSecretSize, _pkeSecretSize + publicKeySize);
    final h = Uint8List.sublistView(secretKey, _pkeSecretSize + publicKeySize, _pkeSecretSize + publicKeySize + 32);
    final z = Uint8List.sublistView(secretKey, secretKeySize - 32);

    // FIPS 203 input check: every coefficient of ek is < q, and the stored
    // hash equals SHA3-256(ek). A failure is an invalid decapsulation key,
    // not implicit rejection.
    if (!decapsulationKeyOk(secretKey)) {
      throw ArgumentError('ML-KEM-768 decapsulate: decapsulation key fails input validation');
    }

    final msg = _pkeDecrypt(cipherText, dkPke);
    final kr = sha3_512Parts([msg, h]);
    final kHat = Uint8List.fromList(Uint8List.sublistView(kr, 0, 32));
    final cipherText2 = _pkeEncrypt(ek, msg, Uint8List.sublistView(kr, 32, 64));
    final kBar = shake256Parts([z, cipherText], 32);

    final valid = equalBytes(cipherText, cipherText2);
    final mask = valid ? 0 : 0xff;
    final out = Uint8List(32);
    for (var i = 0; i < 32; i++) {
      out[i] = (kHat[i] & ~mask) | (kBar[i] & mask);
    }
    return out;
  }

  /// FIPS 203 encapsulation-key check. False when the length is wrong or any
  /// 12-bit coefficient is `≥ q`.
  ///
  /// ByteEncode_12 ∘ ByteDecode_12 is the identity, so the check has to look
  /// at the coefficients themselves (the corrected modulus check).
  static bool encapsulationKeyOk(Uint8List ek) {
    if (ek.length != publicKeySize) return false;
    return _modulusOk(ek);
  }

  /// FIPS 203 decapsulation-key check: length, modulus check on the embedded
  /// encapsulation key, and `h = SHA3-256(ek)`.
  static bool decapsulationKeyOk(Uint8List dk) {
    if (dk.length != secretKeySize) return false;
    final ek = Uint8List.sublistView(dk, _pkeSecretSize, _pkeSecretSize + publicKeySize);
    if (!_modulusOk(ek)) return false;
    final h = Uint8List.sublistView(
      dk,
      _pkeSecretSize + publicKeySize,
      _pkeSecretSize + publicKeySize + 32,
    );
    return equalBytes(h, sha3_256(ek));
  }

  /// True when every 12-bit coefficient of the polynomial vector is `< q`.
  static bool _modulusOk(Uint8List ek) {
    final decoded = decodeVec(Uint8List.sublistView(ek, 0, 384 * k), _poly12, k);
    for (final poly in decoded) {
      for (var i = 0; i < n; i++) {
        if (poly[i] >= q) return false;
      }
    }
    return true;
  }

  static ({Uint8List publicKey, Uint8List secretKey}) _pkeKeygen(Uint8List d) {
    final seed = Uint8List(33);
    seed.setAll(0, d);
    seed[32] = k;
    final hashed = sha3_512(seed);
    final rho = Uint8List.sublistView(hashed, 0, 32);
    final sigma = Uint8List.sublistView(hashed, 32, 64);

    final sHat = <Int32List>[];
    for (var i = 0; i < k; i++) {
      final s = _sampleCbd(_prf(sigma, i, eta1), eta1);
      _ntt.ntt(s);
      sHat.add(s);
    }

    final xof = ShakeXof(rho, 128);
    final tHat = <Int32List>[];
    for (var i = 0; i < k; i++) {
      final e = _sampleCbd(_prf(sigma, k + i, eta1), eta1);
      _ntt.ntt(e);
      for (var j = 0; j < k; j++) {
        final aji = _sampleNtt(xof.get(j, i));
        polyAdd(e, _multiplyNtt(aji, sHat[j]), _mod);
      }
      tHat.add(e);
    }

    final publicKey = Uint8List(publicKeySize);
    publicKey.setAll(0, encodeVec(tHat, _poly12));
    publicKey.setAll(384 * k, rho);
    return (publicKey: publicKey, secretKey: encodeVec(sHat, _poly12));
  }

  static Uint8List _pkeEncrypt(Uint8List publicKey, Uint8List msg, Uint8List coins) {
    final tHat = decodeVec(Uint8List.sublistView(publicKey, 0, 384 * k), _poly12, k);
    final rho = Uint8List.sublistView(publicKey, 384 * k);

    final rHat = <Int32List>[];
    for (var i = 0; i < k; i++) {
      final r = _sampleCbd(_prf(coins, i, eta1), eta1);
      _ntt.ntt(r);
      rHat.add(r);
    }

    final xof = ShakeXof(rho, 128);
    final u = <Int32List>[];
    final tmp2 = Int32List(n);
    for (var i = 0; i < k; i++) {
      final acc = Int32List(n);
      for (var j = 0; j < k; j++) {
        final aij = _sampleNtt(xof.get(i, j));
        polyAdd(acc, _multiplyNtt(aij, rHat[j]), _mod);
      }
      _ntt.invNtt(acc);
      final e1 = _sampleCbd(_prf(coins, k + i, eta2), eta2);
      polyAdd(e1, acc, _mod);
      u.add(e1);
      polyAdd(tmp2, _multiplyNtt(Int32List.fromList(tHat[i]), rHat[i]), _mod);
    }
    _ntt.invNtt(tmp2);
    final e2 = _sampleCbd(_prf(coins, 2 * k, eta2), eta2);
    polyAdd(e2, tmp2, _mod);
    final v = _poly1.decode(msg);
    polyAdd(v, e2, _mod);

    final out = Uint8List(cipherTextSize);
    out.setAll(0, encodeVec(u, _polyU));
    out.setAll(_polyU.bytesLen * k, _polyV.encode(v));
    return out;
  }

  static Uint8List _pkeDecrypt(Uint8List cipherText, Uint8List privateKey) {
    final u = decodeVec(Uint8List.sublistView(cipherText, 0, _polyU.bytesLen * k), _polyU, k);
    final v = _polyV.decode(Uint8List.sublistView(cipherText, _polyU.bytesLen * k));
    final sk = decodeVec(privateKey, _poly12, k);
    final acc = Int32List(n);
    for (var i = 0; i < k; i++) {
      _ntt.ntt(u[i]);
      polyAdd(acc, _multiplyNtt(sk[i], u[i]), _mod);
    }
    _ntt.invNtt(acc);
    polySub(v, acc, _mod);
    return _poly1.encode(v);
  }

  /// PRF_η(s, b) = SHAKE256(s || b, 64η). [nonce] is the single domain byte.
  static Uint8List _prf(Uint8List seed, int nonce, int eta) {
    return shake256Byte(seed, nonce, (eta * n) ~/ 4);
  }

  /// Centered binomial distribution, η ∈ {2, 3}. Bits are taken LSB-first.
  static Int32List _sampleCbd(Uint8List buf, int eta) {
    final r = Int32List(n);
    var bit = 0;
    int next() {
      final value = (buf[bit >> 3] >> (bit & 7)) & 1;
      bit++;
      return value;
    }

    for (var i = 0; i < n; i++) {
      var x = 0;
      var y = 0;
      for (var j = 0; j < eta; j++) {
        x += next();
      }
      for (var j = 0; j < eta; j++) {
        y += next();
      }
      r[i] = _mod(x - y);
    }
    return r;
  }

  /// SampleNTT: 12-bit coefficients rejected when `≥ q`. Blocks are 168 bytes.
  static Int32List _sampleNtt(Uint8List Function() xof) {
    final r = Int32List(n);
    var j = 0;
    while (j < n) {
      final b = xof();
      for (var i = 0; j < n && i + 3 <= b.length; i += 3) {
        final d1 = ((b[i] | (b[i + 1] << 8)) & 0xfff);
        final d2 = (((b[i + 1] >> 4) | (b[i + 2] << 4)) & 0xfff);
        if (d1 < q) r[j++] = d1;
        if (j < n && d2 < q) r[j++] = d2;
      }
    }
    return r;
  }

  /// Product of two NTT vectors in T_q. Destroys [f].
  static Int32List _multiplyNtt(Int32List f, Int32List g) {
    for (var i = 0; i < n ~/ 2; i++) {
      var zeta = _ntt.zetas[64 + (i >> 1)];
      if ((i & 1) == 1) zeta = -zeta;
      final a0 = f[2 * i];
      final a1 = f[2 * i + 1];
      final b0 = g[2 * i];
      final b1 = g[2 * i + 1];
      f[2 * i] = _mod(a1 * b1 * zeta + a0 * b0);
      f[2 * i + 1] = _mod(a0 * b1 + a1 * b0);
    }
    return f;
  }
}
