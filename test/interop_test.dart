import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/src/block.dart';
import 'package:bepqs/src/hybrid_key.dart';
import 'package:bepqs/src/wrapper/hash.dart';
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Future<HybridKey> _unlock(String name, int byte) {
  final irv = Uint8List(32)..fillRange(0, 32, byte);
  final key = HybridKey();
  return key.unlock(name, irv, 22).then((_) => key);
}

void main() {
  test('Node bepqs 1.3.2 HybridKey and Block interop', () async {
    final file = File('test/vectors/interop-node-1.3.2.json');
    expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-vectors.js');
    final doc = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    expect(doc['bepqs'], '1.3.2');

    final a = await _unlock('interop-a', 0x11);
    final b = await _unlock('interop-b', 0x22);
    final aPub = await a.toBuffer();
    final bPub = await b.toBuffer();
    expect(_hexOf(aPub), doc['a']['public']);
    expect(_hexOf(bPub), doc['b']['public']);
    expect(_hexOf(a.id!), doc['a']['id']);
    expect(_hexOf(b.id!), doc['b']['id']);

    final digest = _hex(doc['sha256'] as String);
    final message = _hex(doc['message'] as String);
    expect(Hash.digest('sha256', message), digest);
    await a.verify(digest, _hex(doc['signature'] as String));

    final plain = _hex(doc['plaintext'] as String);
    final block = Block(11);
    block.setEmitter(a);
    block.setReceiver(b);
    final openedU = await block.decrypt(_hex(doc['blockUnsigned'] as String), false);
    final openedS = await block.decrypt(_hex(doc['blockSigned'] as String), true);
    expect(openedU, plain);
    expect(openedS, plain);

    final signature = await a.sign(digest);
    final unsigned = await block.encrypt(plain, false);
    final signed = await block.encrypt(plain, true);
    final out = {
      'aPublic': _hexOf(aPub),
      'bPublic': _hexOf(bPub),
      'sha256': _hexOf(digest),
      'plaintext': _hexOf(plain),
      'signature': _hexOf(signature),
      'blockUnsigned': _hexOf(unsigned),
      'blockSigned': _hexOf(signed),
    };
    File('test/vectors/dart-interop-out.json').writeAsStringSync(jsonEncode(out));
  }, timeout: const Timeout(Duration(minutes: 2)));
}
