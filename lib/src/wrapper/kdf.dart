import 'dart:typed_data';
import 'package:dargon2/dargon2.dart';
import 'package:pointycastle/pointycastle.dart';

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

  /// Derive key using the specified algorithm
  static Future<Uint8List> digest(
    String algo,
    Uint8List password,
    Uint8List salt,
  ) async {
    final algorithm = KdfAlgorithm.fromString(algo);
    switch (algorithm) {
      case KdfAlgorithm.argon2id:
        return _argon2id(password, salt);
      case KdfAlgorithm.scrypt:
        return _scrypt(password, salt);
    }
  }

  /// Argon2id implementation
  static Future<Uint8List> _argon2id(Uint8List password, Uint8List salt) async {
    final argon2 = DArgon2Flutter(salt: Salt(salt));
    
    final result = await argon2.hashPasswordBytes(
      password,
      type: Argon2Type.id,
      iterations: 4,
      memory: 128 * 1024, // 128 MB
      parallelism: 4,
      length: 32,
    );

    return Uint8List.fromList(result.rawBytes);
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
