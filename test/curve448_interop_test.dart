import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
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

Map<String, dynamic> _vector() {
  final file = File('test/vectors/curve448-node-1.3.2.json');
  expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-curve448.js');
  return jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
}

Future<HybridKey> _unlock(String name, int byte, int version) async {
  final key = HybridKey();
  await key.unlock(name, Uint8List.fromList(List.filled(32, byte)), version);
  return key;
}

/// X448, Ed448 and the key versions 10 to 13 that use them, against Node
/// bepqs 1.3.2 and the @noble/curves it uses.
void main() {
  test('Ed448 public keys and signatures match noble', () {
    final data = _vector();
    for (final v in (data['ed448'] as List).cast<Map<String, dynamic>>()) {
      final secret = _hex(v['secret'] as String);
      final public = ed448.secretToPublic(secret);
      expect(_hexOf(public), v['public']);
      for (final s in (v['signatures'] as List).cast<Map<String, dynamic>>()) {
        final message = _hex(s['message'] as String);
        expect(_hexOf(ed448.sign(secret, message)), s['signature'], reason: 'message ${s['message']}');
        expect(ed448.verify(public, message, _hex(s['signature'] as String)), isTrue);
      }
    }
  });

  test('X448 public keys and the shared secret match noble', () {
    final x = _vector()['x448'] as Map<String, dynamic>;
    final a = _hex(x['a'] as String);
    final b = _hex(x['b'] as String);

    expect(_hexOf(x448.backendPublicKey(a)), x['aPublic']);
    expect(_hexOf(x448.backendPublicKey(b)), x['bPublic']);
    expect(_hexOf(x448.backendSharedSecret(privateKey: a, peerPublicKey: _hex(x['bPublic'] as String))), x['shared']);
    expect(_hexOf(x448.backendSharedSecret(privateKey: b, peerPublicKey: _hex(x['aPublic'] as String))), x['shared']);
  });

  test('key versions 10 to 13 export the public keys Node exports', () async {
    for (final v in (_vector()['hybrid'] as List).cast<Map<String, dynamic>>()) {
      final version = v['version'] as int;
      final a = await _unlock('interop-a', 0x11, version);
      final b = await _unlock('interop-b', 0x22, version);
      expect(_hexOf(await a.toBuffer()), v['a'], reason: 'v$version A');
      expect(_hexOf(a.id!), v['aId'], reason: 'v$version A id');
      expect(_hexOf(await b.toBuffer()), v['b'], reason: 'v$version B');
      expect(_hexOf(b.id!), v['bId'], reason: 'v$version B id');
    }
  });

  test('a version 12 HybridSign is the bytes Node signs, and verifies', () async {
    final sign = _vector()['sign'] as Map<String, dynamic>;
    final a = await _unlock('interop-a', 0x11, 12);
    final digest = _hex(sign['sha256'] as String);

    await a.verify(digest, _hex(sign['signature'] as String));
    expect(_hexOf(await a.sign(digest)), sign['signature']);
  });

  test('opens Node blocks between version 12 keys, and writes ones Node opens', () async {
    final data = _vector();
    final b = data['block'] as Map<String, dynamic>;
    final sender = await _unlock('interop-a', 0x11, 12);
    final receiver = await _unlock('interop-b', 0x22, 12);
    final block = Block(b['version'] as int)
      ..setEmitter(sender)
      ..setReceiver(receiver);
    final plain = _hex(b['plaintext'] as String);

    expect(await block.decrypt(_hex(b['unsigned'] as String), false), plain);
    expect(await block.decrypt(_hex(b['signed'] as String), true), plain);

    File('test/vectors/dart-curve448-out.json').writeAsStringSync(jsonEncode({
      'plaintext': b['plaintext'],
      'unsigned': _hexOf(await block.encrypt(plain, false)),
      'signed': _hexOf(await block.encrypt(plain, true)),
    }));
  });
}
