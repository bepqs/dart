import 'dart:typed_data';

/// Number-theoretic transform shared by ML-KEM (q = 3329) and ML-DSA (q = 8380417).
///
/// The iteration order follows FIPS 203 / FIPS 204. Kyber stops one layer early
/// because Z_q has a 256th root of unity and not a 512th one; Dilithium runs
/// the full transform and multiplies coefficient-wise.
class CrystalNtt {
  final int n;
  final int q;
  final int f;
  final int brvBits;
  final bool isKyber;
  final Int32List zetas;
  final int _len1;
  final int _len2;

  CrystalNtt({
    required this.n,
    required this.q,
    required this.f,
    required int rootOfUnity,
    required this.brvBits,
    required this.isKyber,
  })  : zetas = Int32List(n),
        _len1 = isKyber ? 128 : n,
        _len2 = isKyber ? 1 : 0 {
    for (var i = 0; i < n; i++) {
      zetas[i] = _modPow(rootOfUnity, _bitReverse(i, brvBits), q);
    }
  }

  static int _bitReverse(int value, int bits) {
    var n = value;
    var reversed = 0;
    for (var i = 0; i < bits; i++) {
      reversed = (reversed << 1) | (n & 1);
      n >>= 1;
    }
    return reversed;
  }

  static int _modPow(int base, int exp, int mod) {
    var result = 1;
    var b = base % mod;
    var e = exp;
    while (e > 0) {
      if ((e & 1) == 1) result = (result * b) % mod;
      b = (b * b) % mod;
      e >>= 1;
    }
    return result;
  }

  /// Representative in `[0, modulo)`.
  int mod(int a, [int? modulo]) {
    final m = modulo ?? q;
    final r = a % m;
    return r < 0 ? r + m : r;
  }

  /// Centered representative in `(-modulo/2, modulo/2]`.
  int smod(int a, [int? modulo]) {
    final m = modulo ?? q;
    final r = mod(a, m);
    return r > (m >> 1) ? r - m : r;
  }

  void ntt(Int32List r) {
    var k = 1;
    for (var len = 128; len > _len2; len >>= 1) {
      for (var start = 0; start < n; start += 2 * len) {
        final zeta = zetas[k++];
        for (var j = start; j < start + len; j++) {
          final t = mod(zeta * r[j + len]);
          r[j + len] = mod(r[j] - t);
          r[j] = mod(r[j] + t);
        }
      }
    }
  }

  void invNtt(Int32List r) {
    var k = _len1 - 1;
    for (var len = 1 + _len2; len < _len1 + _len2; len <<= 1) {
      for (var start = 0; start < n; start += 2 * len) {
        final zeta = zetas[k--];
        for (var j = start; j < start + len; j++) {
          final t = r[j];
          r[j] = mod(t + r[j + len]);
          r[j + len] = mod(zeta * (r[j + len] - t));
        }
      }
    }
    for (var i = 0; i < r.length; i++) {
      r[i] = mod(f * r[i]);
    }
  }

  Int32List nttCopy(Int32List poly) {
    final copy = Int32List.fromList(poly);
    ntt(copy);
    return copy;
  }
}

/// Little-endian bit packing of polynomial coefficients into [d]-bit fields.
class BitsCoder {
  final int d;
  final int n;
  final int Function(int) encodeCoef;
  final int Function(int) decodeCoef;
  final int bytesLen;
  final int mask;

  BitsCoder({
    required this.d,
    required this.encodeCoef,
    required this.decodeCoef,
    this.n = 256,
  })  : bytesLen = d * (256 ~/ 8),
        mask = (1 << d) - 1;

  Uint8List encode(Int32List poly) {
    final out = Uint8List(bytesLen);
    var buf = 0;
    var bufLen = 0;
    var pos = 0;
    for (var i = 0; i < poly.length; i++) {
      buf |= (encodeCoef(poly[i]) & mask) << bufLen;
      bufLen += d;
      while (bufLen >= 8) {
        out[pos++] = buf & 0xff;
        buf >>= 8;
        bufLen -= 8;
      }
    }
    return out;
  }

  Int32List decode(Uint8List bytes) {
    final out = Int32List(n);
    var buf = 0;
    var bufLen = 0;
    var pos = 0;
    for (var i = 0; i < bytes.length; i++) {
      buf |= bytes[i] << bufLen;
      bufLen += 8;
      while (bufLen >= d) {
        out[pos++] = decodeCoef(buf & mask);
        buf >>= d;
        bufLen -= d;
      }
    }
    return out;
  }
}

int _id(int n) => n;

BitsCoder bitPack(int d, {int Function(int)? encodeCoef, int Function(int)? decodeCoef}) {
  return BitsCoder(
    d: d,
    encodeCoef: encodeCoef ?? _id,
    decodeCoef: decodeCoef ?? _id,
  );
}

Uint8List encodeVec(List<Int32List> vec, BitsCoder coder) {
  final out = Uint8List(vec.length * coder.bytesLen);
  var pos = 0;
  for (final poly in vec) {
    final bytes = coder.encode(poly);
    out.setRange(pos, pos + bytes.length, bytes);
    pos += bytes.length;
  }
  return out;
}

List<Int32List> decodeVec(Uint8List bytes, BitsCoder coder, int count) {
  final expected = coder.bytesLen * count;
  if (bytes.length != expected) {
    throw ArgumentError('vector: expected $expected bytes, got ${bytes.length}');
  }
  final out = <Int32List>[];
  for (var i = 0; i < count; i++) {
    final start = i * coder.bytesLen;
    out.add(coder.decode(Uint8List.sublistView(bytes, start, start + coder.bytesLen)));
  }
  return out;
}

void polyAdd(Int32List a, Int32List b, int Function(int) mod) {
  for (var i = 0; i < a.length; i++) {
    a[i] = mod(a[i] + b[i]);
  }
}

void polySub(Int32List a, Int32List b, int Function(int) mod) {
  for (var i = 0; i < a.length; i++) {
    a[i] = mod(a[i] - b[i]);
  }
}
