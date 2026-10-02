import 'dart:typed_data';

import 'package:dargon2/dargon2.dart';

/// Argon2id via the Dart VM. Flutter does not load this file.
Future<Uint8List> argon2id(Uint8List password, Uint8List salt) async {
  final result = await argon2.hashPasswordBytes(
    password,
    salt: Salt(salt),
    type: Argon2Type.id,
    iterations: 4,
    memory: 128 * 1024,
    parallelism: 4,
    length: 32,
  );
  return Uint8List.fromList(result.rawBytes);
}
