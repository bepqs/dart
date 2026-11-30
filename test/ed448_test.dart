import 'package:bepqs/src/third_party/ed448/ed448.dart' as ed448;
import 'package:test/test.dart';

void main() {
  group('Ed448 (vendored)', () {
    test('Sign and verify', () {
      final secret = ed448.generateSecret();
      final public = ed448.secretToPublic(secret);
      final message = [1, 2, 3];
      final signature = ed448.sign(secret, message);
      expect(ed448.verify(public, message, signature), isTrue);
      expect(ed448.verify(public, [1, 2, 4], signature), isFalse);
    });

    test('Rejects x = 0 encodings with the sign bit set (RFC 8032 5.2.3)', () {
      // y = 1 and y = p - 1 with x_0 = 1: not in the torsion list, and
      // upstream's dead `x2 == 0` branch let them decode as the identity, so
      // the all-zero scalar signature R = public, s = 0 verified.
      // p - 1 = 2^448 - 2^224 - 2, little-endian over 56 bytes, then the
      // 57th (sign) byte.
      final pMinusOne = List<int>.filled(57, 0xff)
        ..[0] = 0xfe
        ..[28] = 0xfe
        ..[56] = 0x00;
      final one = List<int>.filled(57, 0)..[0] = 1;
      for (final y in [one, pMinusOne]) {
        final public = List<int>.of(y)..[56] |= 0x80;
        final signature = [...public, ...List<int>.filled(57, 0)];
        expect(ed448.isTorsionPointEncoding(public), isFalse);
        expect(ed448.verify(public, [1, 2, 3], signature), isFalse, reason: 'y = ${y == one ? 1 : 'p - 1'}');
      }
    });
  });
}
