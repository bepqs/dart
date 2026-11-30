import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/src/third_party/ed448/ed448.dart' as ed448;
import 'package:bepqs/src/third_party/x448/backend_pure.dart' as x448;
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(List<int> bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Map<String, dynamic> _vectors() =>
    jsonDecode(File('test/vectors/rfc-curve448.json').readAsStringSync()) as Map<String, dynamic>;

Uint8List _x448(Uint8List scalar, Uint8List u) => x448.backendSharedSecret(privateKey: scalar, peerPublicKey: u);

/// The copied-in X448 and Ed448 against the RFC known-answer vectors
/// (test/vectors/rfc-curve448.json): RFC 7748 sections 5.2 and 6.2, and
/// RFC 8032 section 7.4 without a context, which is what ed448.js uses.
void main() {
  test('X448 gives the RFC 7748 outputs', () {
    final x = _vectors()['x448'] as Map<String, dynamic>;
    for (final v in (x['vectors'] as List).cast<Map<String, dynamic>>()) {
      expect(_hexOf(_x448(_hex(v['scalar'] as String), _hex(v['u'] as String))), v['output']);
    }
  });

  test('X448 iterated 1 and 1000 times gives the RFC 7748 results', () {
    final iterations = (_vectors()['x448'] as Map<String, dynamic>)['iterations'] as Map<String, dynamic>;
    var k = Uint8List(56)..[0] = 5;
    var u = Uint8List(56)..[0] = 5;
    for (var i = 1; i <= 1000; i++) {
      final next = _x448(k, u);
      u = k;
      k = next;
      if (i == 1) expect(_hexOf(k), iterations['1']);
    }
    expect(_hexOf(k), iterations['1000']);
  });

  test('X448 Diffie-Hellman gives the RFC 7748 public keys and shared secret', () {
    final dh = (_vectors()['x448'] as Map<String, dynamic>)['dh'] as Map<String, dynamic>;
    final a = _hex(dh['a'] as String);
    final b = _hex(dh['b'] as String);

    expect(_hexOf(x448.backendPublicKey(a)), dh['aPublic']);
    expect(_hexOf(x448.backendPublicKey(b)), dh['bPublic']);
    expect(_hexOf(_x448(a, _hex(dh['bPublic'] as String))), dh['shared']);
    expect(_hexOf(_x448(b, _hex(dh['aPublic'] as String))), dh['shared']);
  });

  test('Ed448 gives the RFC 8032 public keys and signatures, and verifies them', () {
    final vectors = (_vectors()['ed448'] as List).cast<Map<String, dynamic>>();
    expect(vectors, hasLength(8));
    for (final v in vectors) {
      final secret = _hex(v['secret'] as String);
      final message = _hex(v['message'] as String);
      final signature = _hex(v['signature'] as String);

      expect(_hexOf(ed448.secretToPublic(secret)), v['public'], reason: v['name'] as String);
      expect(_hexOf(ed448.sign(secret, message)), v['signature'], reason: v['name'] as String);
      expect(ed448.verify(_hex(v['public'] as String), message, signature), isTrue, reason: v['name'] as String);
    }
  });

  // noble's zip215 verify accepts this signature: it hashes R re-encoded
  // canonically. RFC 8032 hashes R as given, so k changes and it fails here.
  test('Ed448 refuses an honest signature whose R is re-encoded as y + p (noble zip215 accepts it)', () {
    final v = (_vectors()['ed448'] as List).cast<Map<String, dynamic>>()[1];
    final public = _hex(v['public'] as String);
    final message = _hex(v['message'] as String);
    final signature = _hex(v['signature'] as String);

    // R is the first 57 bytes, little-endian: y in the low 455 bits, then the sign of x.
    var r = BigInt.zero;
    for (final byte in signature.sublist(0, 57).reversed) {
      r = (r << 8) | BigInt.from(byte);
    }
    final sign = r >> 455;
    final y = r & ((BigInt.one << 455) - BigInt.one);
    final p = BigInt.two.pow(448) - BigInt.two.pow(224) - BigInt.one;
    var encoded = (sign << 455) | (y + p);
    final forged = Uint8List.fromList(signature);
    for (var i = 0; i < 57; i++) {
      forged[i] = (encoded & BigInt.from(0xff)).toInt();
      encoded >>= 8;
    }

    expect(ed448.verify(public, message, signature), isTrue);
    expect(ed448.verify(public, message, forged), isFalse);
  });
}
