import 'dart:typed_data';
import 'package:pointycastle/pointycastle.dart';
import 'package:hashlib/hashlib.dart' as hashlib;

/// Hash algorithm identifiers
enum HashAlgorithm {
  sha256('sha256', 256, 256),
  blake2s256('blake2s256', 256, 256),
  keccak256('keccak256', 256, 256);

  final String name;
  final int outSize;
  final int hmacStrength;

  const HashAlgorithm(this.name, this.outSize, this.hmacStrength);

  static HashAlgorithm fromString(String name) {
    final lower = name.toLowerCase();
    return HashAlgorithm.values.firstWhere(
      (algo) => algo.name == lower,
      orElse: () => throw ArgumentError('Unknown hash algorithm: $name'),
    );
  }
}

/// Abstract hash interface
abstract class HashInstance {
  void update(Uint8List data);
  Uint8List digest();
  int get outputSize;
}

/// SHA-256 implementation using PointyCastle
class _Sha256Hash implements HashInstance {
  final Digest _digest = Digest('SHA-256');
  final List<Uint8List> _chunks = [];

  @override
  void update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
  }

  @override
  Uint8List digest() {
    _digest.reset();
    for (final chunk in _chunks) {
      _digest.update(chunk, 0, chunk.length);
    }
    final out = Uint8List(32);
    _digest.doFinal(out, 0);
    return out;
  }

  @override
  int get outputSize => 32;
}

/// BLAKE2s-256 implementation using hashlib
class _Blake2s256Hash implements HashInstance {
  final hashlib.Blake2sHash _hash = hashlib.blake2s256.createSink();

  @override
  void update(Uint8List data) {
    _hash.add(data);
  }

  @override
  Uint8List digest() {
    return Uint8List.fromList(_hash.digest().bytes);
  }

  @override
  int get outputSize => 32;
}

/// KECCAK-256 implementation using PointyCastle
class _Keccak256Hash implements HashInstance {
  final Digest _digest = Digest('Keccak/256');
  final List<Uint8List> _chunks = [];

  @override
  void update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
  }

  @override
  Uint8List digest() {
    _digest.reset();
    for (final chunk in _chunks) {
      _digest.update(chunk, 0, chunk.length);
    }
    final out = Uint8List(32);
    _digest.doFinal(out, 0);
    return out;
  }

  @override
  int get outputSize => 32;
}

/// Hash wrapper providing unified interface for multiple hash algorithms
class Hash {
  /// List of supported algorithms
  static List<String> list() {
    return HashAlgorithm.values.map((a) => a.name).toList();
  }

  /// Get algorithm info
  static HashAlgorithm get(String algo) {
    return HashAlgorithm.fromString(algo);
  }

  /// Initialize a hash instance for the given algorithm
  static HashInstance init(String algo) {
    final algorithm = HashAlgorithm.fromString(algo);
    switch (algorithm) {
      case HashAlgorithm.sha256:
        return _Sha256Hash();
      case HashAlgorithm.blake2s256:
        return _Blake2s256Hash();
      case HashAlgorithm.keccak256:
        return _Keccak256Hash();
    }
  }

  /// Compute hash in one shot
  static Uint8List digest(String algo, Uint8List data) {
    final h = init(algo);
    h.update(data);
    return h.digest();
  }
}
