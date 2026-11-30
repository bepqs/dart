import 'dart:typed_data';

import 'package:hashlib/hashlib.dart';

/// Argon2id with the same parameters as Node bepqs (hash-wasm):
/// t=4, m=128 MiB, p=4, 32-byte output.
///
/// hashlib is pure Dart, so this runs on the Dart VM and in Flutter apps
/// alike. It is synchronous and uses 128 MiB: an app should call it off its
/// UI isolate (for example with `Isolate.run`).
///
/// dargon2 3.2.1 does not compile on current Dart (`waitFor` was removed),
/// so hashlib is used instead.
///
/// As hash-wasm, it refuses an empty password and a salt under 8 bytes, so
/// Dart cannot make a key the JS library could never derive again.
Future<Uint8List> argon2id(Uint8List password, Uint8List salt) async {
  if (password.isEmpty) {
    throw ArgumentError.value(password, 'password', 'Password must be specified');
  }
  if (salt.length < _minimumSaltLength) {
    throw ArgumentError.value(salt, 'salt', 'Salt should be at least $_minimumSaltLength bytes long');
  }
  final digest = Argon2(
    salt: salt,
    type: Argon2Type.argon2id,
    hashLength: 32,
    iterations: 4,
    parallelism: 4,
    memorySizeKB: 128 * 1024,
  ).convert(password);
  return Uint8List.fromList(digest.bytes);
}

/// hash-wasm's (and RFC 9106's) minimum.
const _minimumSaltLength = 8;
