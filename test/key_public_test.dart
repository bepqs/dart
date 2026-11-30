import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(Uint8List bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// Keys.getPublic against keys.js (Node bepqs 1.3.2).
void main() {
  test('publishes what Node bepqs 1.3.2 publishes, for all keys and per group', () async {
    final file = File('test/vectors/key-public-node-1.3.2.json');
    expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-key-public.js');
    final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;

    final wallet = UserWallet();
    await wallet.create(11);
    wallet.irv = _hex(data['irv'] as String);
    for (final step in (data['plan'] as List).cast<Map<String, dynamic>>()) {
      final key = await wallet.keys.unlock(step['name'] as String, step['version'] as int, step['position'] as int);
      key.revoked = step['revoked'] as bool;
    }

    expect(_hexOf(await wallet.keys.getPublic()), data['all']);
    for (final entry in (data['groups'] as Map<String, dynamic>).entries) {
      expect(_hexOf(await wallet.keys.getPublic(entry.key)), entry.value, reason: entry.key);
    }
  });

  test('groupOf reads the domain of a full name', () {
    expect(Keys.groupOf('hyperproofK22://fab.kipmi:0'), 'fab.kipmi');
    expect(Keys.groupOf(Keys.fullName('_wk', 12, 3)), '_wk');
  });
}
