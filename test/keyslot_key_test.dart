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

void main() {
  test('getKey gives what Node bepqs 1.3.2 gives, for non-ASCII names too', () async {
    final file = File('test/vectors/keyslot-keys-node-1.3.2.json');
    expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-keyslot-keys.js');
    final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    final keyslot = Keyslot()
      ..config = Config.keyslotVersions[data['version'] as int]
      ..secret = _hex(data['secret'] as String);

    for (final v in (data['vectors'] as List).cast<Map<String, dynamic>>()) {
      expect(_hexOf(await keyslot.getKey(v['name'] as String)), v['key'], reason: v['name'] as String);
    }
  });

  test('a name that differs only above U+00FF gives another key', () async {
    final keyslot = Keyslot()
      ..config = Config.keyslotVersions[10]
      ..secret = Uint8List.fromList(List.generate(128, (i) => i));

    // The low byte of U+0276 is "v".
    expect(await keyslot.getKey('keyɶ'), isNot(equals(await keyslot.getKey('keyv'))));
  });
}
