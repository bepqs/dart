import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:hashlib/hashlib.dart';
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
  test('Argon2id gives what Node bepqs 1.3.2 gives', () async {
    final file = File('test/vectors/kdf-node-1.3.2.json');
    expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-kdf.js');
    final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    final vectors = (data['vectors'] as List).cast<Map<String, dynamic>>();

    expect(vectors, isNotEmpty);
    for (final v in vectors) {
      final digest = await Kdf.digest(v['algo'] as String, _hex(v['password'] as String), _hex(v['salt'] as String));
      expect(_hexOf(digest), v['digest'], reason: 'password ${v['password']}, salt ${v['salt']}');
    }
  });

  test('Argon2id refuses what hash-wasm refuses', () async {
    final salt = Uint8List.fromList(List.filled(16, 1));

    await expectLater(Kdf.digest('argon2id', Uint8List(0), salt), throwsArgumentError);
    await expectLater(
      Kdf.digest('argon2id', Uint8List.fromList([1, 2]), Uint8List(7)),
      throwsArgumentError,
    );
  });

  test('hashlib Argon2id gives the RFC 9106 section 5.3 tag', () {
    // The implementation Kdf uses, with the RFC's parameters, secret and
    // associated data (Kdf itself runs it with t=4, m=128 MiB, p=4 and
    // neither, as hash-wasm does).
    final tag = Argon2(
      type: Argon2Type.argon2id,
      version: Argon2Version.v13,
      iterations: 3,
      memorySizeKB: 32,
      parallelism: 4,
      hashLength: 32,
      salt: List.filled(16, 0x02),
      key: List.filled(8, 0x03),
      personalization: List.filled(12, 0x04),
    ).convert(List.filled(32, 0x01));

    expect(tag.hex(), '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
  });
}
