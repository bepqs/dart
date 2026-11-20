import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:bepqs/proto.dart' as proto;
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(Uint8List bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('secretFor gives the secret Node bepqs 1.3.2 gives, for every version', () async {
    final file = File('test/vectors/key-secrets-node-1.3.2.json');
    expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-key-secrets.js');
    final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    final irv = _hex(data['irv'] as String);
    final vectors = (data['vectors'] as List).cast<Map<String, dynamic>>();

    expect({for (final v in vectors) v['version']}, Config.keysWalletVersions.keys.toSet());
    for (final v in vectors) {
      final secret = await HybridKey.secretFor(v['name'] as String, irv, v['version'] as int);
      expect(_hexOf(secret), v['secret'], reason: v['name'] as String);
    }
  });

  test('secretFor gives what unlock then getSecret give', () async {
    final irv = Uint8List.fromList(List.generate(64, (i) => 255 - i));
    for (final entry in Config.keysWalletVersions.entries) {
      // unlock cannot derive X448 or Ed448 yet (versions 10 to 13).
      if (entry.value.algos.any((algo) => algo == 'x448' || algo == 'ed448')) continue;
      final name = Keys.fullName('example.org', entry.key);
      final key = HybridKey();
      await key.unlock(name, irv, entry.key);

      expect(await HybridKey.secretFor(name, irv, entry.key), equals(await key.getSecret()), reason: name);
    }
  });

  test('names that differ only above U+00FF give different secrets', () async {
    // The low byte of U+0276 is the "v" of pods1-dev.
    final irv = Uint8List.fromList(List.generate(64, (i) => i));
    final dev = await HybridKey.secretFor(Keys.fullName('pods1-dev', 22), irv, 22);
    final other = await HybridKey.secretFor(Keys.fullName('pods1-deɶ', 22), irv, 22);

    expect(other, isNot(equals(dev)));
  });

  test('a secret read through package:bepqs/proto.dart has its three fields', () async {
    final irv = Uint8List.fromList(List.generate(64, (i) => i));
    final message = proto.Message.fromBuffer(await HybridKey.secretFor(Keys.fullName('pods1-dev', 22), irv, 22));
    final secret = message.hybridKeySecret;

    expect(secret.hasVersion(), isTrue);
    expect(secret.hasNonce(), isTrue);
    expect(secret.hasEntropy(), isTrue);
  });

  test('secretFor refuses an unknown version', () async {
    await expectLater(HybridKey.secretFor('example.org', Uint8List(64), 99), throwsArgumentError);
  });
}
