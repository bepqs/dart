import 'dart:typed_data';

import 'package:pointycastle/key_derivators/api.dart';
import 'package:pointycastle/key_derivators/scrypt.dart';

import 'argon2.dart';

/// KDF algorithm identifiers
enum KdfAlgorithm {
  argon2id('argon2id'),
  scrypt('scrypt');

  final String name;

  const KdfAlgorithm(this.name);

  static KdfAlgorithm fromString(String name) {
    final lower = name.toLowerCase();
    return KdfAlgorithm.values.firstWhere(
      (algo) => algo.name == lower,
      orElse: () => throw ArgumentError('Unknown KDF algorithm: $name'),
    );
  }
}

/// Key Derivation Function wrapper
class Kdf {
  /// List of supported algorithms
  static List<String> list() {
    return KdfAlgorithm.values.map((a) => a.name).toList();
  }

  /// Get algorithm by name
  static KdfAlgorithm get(String algo) {
    return KdfAlgorithm.fromString(algo);
  }

  /// Derive key using the specified algorithm.
  ///
  /// Argon2id runs with Node bepqs' parameters (t=4, m=128 MiB, p=4): it is
  /// synchronous and needs 128 MiB, so an app should call it off its UI
  /// isolate (for example with `Isolate.run`). Like hash-wasm, it refuses an
  /// empty password and a salt under 8 bytes ([ArgumentError]).
  static Future<Uint8List> digest(
    String algo,
    Uint8List password,
    Uint8List salt,
  ) async {
    final algorithm = KdfAlgorithm.fromString(algo);
    switch (algorithm) {
      case KdfAlgorithm.argon2id:
        return argon2id(password, salt);
      case KdfAlgorithm.scrypt:
        return _scrypt(password, salt);
    }
  }

  /// Scrypt implementation using PointyCastle
  static Future<Uint8List> _scrypt(Uint8List password, Uint8List salt) async {
    final scrypt = Scrypt()
      ..init(ScryptParameters(
        1024 * 16, // N
        16, // r
        4, // p
        32, // desired key length
        salt,
      ));
    return scrypt.process(password);
  }
}
