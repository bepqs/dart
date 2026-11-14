import 'dart:typed_data';

import 'package:hashlib/hashlib.dart';

/// Argon2id with the same parameters as Node bepqs (hash-wasm):
/// t=4, m=128 MiB, p=4, 32-byte output.
///
/// dargon2 3.2.1 does not compile on current Dart (`waitFor` was removed),
/// so the VM build uses hashlib instead.
Future<Uint8List> argon2id(Uint8List password, Uint8List salt) async {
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
