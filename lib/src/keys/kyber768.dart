import 'dart:typed_data';
import 'key_algorithm.dart';
import '../pqc/ml_kem.dart';

/// ML-KEM (Kyber768) post-quantum key encapsulation mechanism
class Kyber768Key extends KeyAlgorithm {
  @override
  String get name => 'CRYSTALS-Kyber768';

  @override
  bool get forKEM => true;

  MlKem768KeyPair? _keyPair;

  @override
  Future<void> unlock() async {
    if (key?.rand == null) {
      throw StateError('DRBG not initialized');
    }

    // Generate 64 bytes of deterministic randomness for Kyber768
    final seed = await key!.rand!.generate(64);
    
    // Generate key pair
    _keyPair = MlKem768.keygen(seed);
    pk = _keyPair!.publicKey;
  }

  @override
  void lock() {
    _keyPair = null;
  }

  @override
  Future<Uint8List> toBuffer() async {
    if (pk == null) throw StateError('Key not unlocked');
    return pk!;
  }

  @override
  Future<void> fromBuffer(Uint8List buffer) async {
    pk = Uint8List.fromList(buffer);
    _keyPair = null;
  }

  @override
  Future<({Uint8List capsule, Uint8List secret})> encap(KeyAlgorithm destination) async {
    if (destination.pk == null) {
      throw StateError('Destination public key not available');
    }

    final result = MlKem768.encapsulate(destination.pk!);
    return (capsule: result.cipherText, secret: result.sharedSecret);
  }

  @override
  Future<Uint8List> decap(Uint8List cipherText) async {
    if (_keyPair == null) {
      throw StateError('Private key not available');
    }

    return MlKem768.decapsulate(cipherText, _keyPair!.secretKey);
  }
}
