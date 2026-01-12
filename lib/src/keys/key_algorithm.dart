import 'dart:typed_data';
import '../hybrid_key.dart';

/// Base interface for all key algorithms
abstract class KeyAlgorithm {
  /// Algorithm name
  String get name;
  
  /// Reference to parent hybrid key
  HybridKey? key;
  
  /// Public key bytes
  Uint8List? pk;
  
  /// Is this algorithm for Diffie-Hellman key exchange?
  bool get forDH => false;
  
  /// Is this algorithm for Key Encapsulation Mechanism?
  bool get forKEM => false;
  
  /// Is this algorithm for Digital Signature?
  bool get forDSA => false;

  /// Unlock/generate the key pair from DRBG
  Future<void> unlock();

  /// Lock/clear private key material
  void lock();

  /// Export public key to buffer
  Future<Uint8List> toBuffer();

  /// Import public key from buffer
  Future<void> fromBuffer(Uint8List buffer);

  /// Derive shared secret (for DH algorithms)
  Future<Uint8List> derive(KeyAlgorithm destination) {
    throw UnimplementedError('$name does not support DH');
  }

  /// Encapsulate (for KEM algorithms)
  Future<({Uint8List capsule, Uint8List secret})> encap(KeyAlgorithm destination) {
    throw UnimplementedError('$name does not support KEM');
  }

  /// Decapsulate (for KEM algorithms)
  Future<Uint8List> decap(Uint8List cipherText) {
    throw UnimplementedError('$name does not support KEM');
  }

  /// Sign message (for DSA algorithms)
  Future<Uint8List> sign(Uint8List msgHash) {
    throw UnimplementedError('$name does not support DSA');
  }

  /// Verify signature (for DSA algorithms)
  Future<void> verify(Uint8List msgHash, Uint8List signature) {
    throw UnimplementedError('$name does not support DSA');
  }
}
