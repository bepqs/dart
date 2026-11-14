import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/src/pqc/ml_dsa.dart';
import 'package:bepqs/src/pqc/ml_kem.dart';
import 'package:test/test.dart';

Map<String, dynamic> _json(String name) {
  final text = File('test/vectors/$name').readAsStringSync();
  return jsonDecode(text) as Map<String, dynamic>;
}

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void _expectHex(Uint8List actual, String expectedHex, String label) {
  final got = _hexOf(actual);
  final expected = expectedHex.toLowerCase();
  if (got == expected) return;
  final n = got.length < expected.length ? got.length : expected.length;
  var i = 0;
  while (i < n && got[i] == expected[i]) {
    i++;
  }
  final end = i + 16;
  fail(
    '$label mismatch at hex char $i '
    '(got ${got.length} chars, expected ${expected.length}); '
    'got ${got.substring(i, end > got.length ? got.length : end)} '
    'expected ${expected.substring(i, end > expected.length ? expected.length : end)}',
  );
}

Uint8List _rnd(Map<String, dynamic> t) =>
    t['rnd'] == null ? Uint8List(32) : _hex(t['rnd'] as String);

Uint8List _sign(Map<String, dynamic> group, Map<String, dynamic> t) {
  final sk = _hex(t['sk'] as String);
  final rnd = _rnd(t);
  if (group['signatureInterface'] == 'internal') {
    if (group['externalMu'] == true) {
      return MlDsa65.signInternal(sk, Uint8List(0), rnd, mu: _hex(t['mu'] as String));
    }
    return MlDsa65.signInternal(sk, _hex(t['message'] as String), rnd);
  }
  final ctx = t['context'] == null ? null : _hex(t['context'] as String);
  final pre = group['preHash'] == 'preHash' ? t['hashAlg'] as String : null;
  return MlDsa65.sign(
    _hex(t['message'] as String),
    sk,
    ctx: ctx,
    rnd: t['rnd'] == null ? null : rnd,
    preHash: pre,
  );
}

bool _verify(Map<String, dynamic> group, Map<String, dynamic> t) {
  final pk = _hex(t['pk'] as String);
  final sig = _hex(t['signature'] as String);
  if (group['signatureInterface'] == 'internal') {
    if (group['externalMu'] == true) {
      return MlDsa65.verifyInternal(pk, Uint8List(0), sig, mu: _hex(t['mu'] as String));
    }
    return MlDsa65.verifyInternal(pk, _hex(t['message'] as String), sig);
  }
  final ctx = t['context'] == null ? null : _hex(t['context'] as String);
  final pre = group['preHash'] == 'preHash' ? t['hashAlg'] as String : null;
  return MlDsa65.verify(
    _hex(t['message'] as String),
    sig,
    pk,
    ctx: ctx,
    preHash: pre,
  );
}

void main() {
  final kemKg = _json('ml-kem-768-keygen.json');
  for (final raw in kemKg['tests'] as List) {
    final t = raw as Map<String, dynamic>;
    test('ML-KEM-768 keyGen tcId ${t['tcId']}', () {
      final seed = Uint8List(64)
        ..setAll(0, _hex(t['d'] as String))
        ..setAll(32, _hex(t['z'] as String));
      final kp = MlKem768.keygen(seed);
      _expectHex(kp.publicKey, t['ek'] as String, 'ek ${t['tcId']}');
      _expectHex(kp.secretKey, t['dk'] as String, 'dk ${t['tcId']}');
    });
  }

  final kem = _json('ml-kem-768-encapdecap.json');
  for (final rawG in kem['groups'] as List) {
    final g = rawG as Map<String, dynamic>;
    final fn = g['function'] as String;
    for (final raw in g['tests'] as List) {
      final t = raw as Map<String, dynamic>;
      test('ML-KEM-768 $fn tcId ${t['tcId']}', () {
        if (fn == 'encapsulation') {
          final result = MlKem768.encapsulate(_hex(t['ek'] as String), _hex(t['m'] as String));
          _expectHex(result.cipherText, t['c'] as String, 'c ${t['tcId']}');
          _expectHex(result.sharedSecret, t['k'] as String, 'k ${t['tcId']}');
        } else if (fn == 'decapsulation') {
          final k = MlKem768.decapsulate(_hex(t['c'] as String), _hex(t['dk'] as String));
          _expectHex(k, t['k'] as String, 'k ${t['tcId']}');
        } else if (fn == 'encapsulationKeyCheck') {
          expect(MlKem768.encapsulationKeyOk(_hex(t['ek'] as String)), t['testPassed'],
              reason: '${t['tcId']} ${t['reason']}');
        } else if (fn == 'decapsulationKeyCheck') {
          expect(MlKem768.decapsulationKeyOk(_hex(t['dk'] as String)), t['testPassed'],
              reason: '${t['tcId']} ${t['reason']}');
        } else {
          fail('unknown function $fn');
        }
      });
    }
  }

  final dsaKg = _json('ml-dsa-65-keygen.json');
  for (final raw in dsaKg['tests'] as List) {
    final t = raw as Map<String, dynamic>;
    test('ML-DSA-65 keyGen tcId ${t['tcId']}', () {
      final kp = MlDsa65.keygen(_hex(t['seed'] as String));
      _expectHex(kp.publicKey, t['pk'] as String, 'pk ${t['tcId']}');
      _expectHex(kp.secretKey, t['sk'] as String, 'sk ${t['tcId']}');
    });
  }

  final siggen = _json('ml-dsa-65-siggen.json');
  for (final rawG in siggen['groups'] as List) {
    final g = rawG as Map<String, dynamic>;
    test(
      'ML-DSA-65 sigGen tg ${g['tgId']} ${g['signatureInterface']} ${g['preHash']}',
      () {
        for (final raw in g['tests'] as List) {
          final t = raw as Map<String, dynamic>;
          final sig = _sign(g, t);
          _expectHex(sig, t['signature'] as String, 'sig ${t['tcId']} hash ${t['hashAlg']}');
        }
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );
  }

  final sigver = _json('ml-dsa-65-sigver.json');
  for (final rawG in sigver['groups'] as List) {
    final g = rawG as Map<String, dynamic>;
    test(
      'ML-DSA-65 sigVer tg ${g['tgId']} ${g['signatureInterface']} ${g['preHash']}',
      () {
        for (final raw in g['tests'] as List) {
          final t = raw as Map<String, dynamic>;
          expect(_verify(g, t), t['testPassed'], reason: '${t['tcId']} ${t['reason']}');
        }
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );
  }
}
