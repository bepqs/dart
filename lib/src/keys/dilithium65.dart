import 'dart:typed_data';
import 'key_algorithm.dart';
import '../pqc/ml_dsa.dart';

/// ML-DSA (Dilithium65/Dilithium3) post-quantum digital signature
class Dilithium65Key extends KeyAlgorithm {
  @override
  String get name => 'CRYSTALS-Dilithium65';

  @override
  bool get forDSA => true;

  MlDsa65KeyPair? _keyPair;

  @override
  Future<void> unlock() async {
    if (key?.rand == null) {
      throw StateError('DRBG not initialized');
    }

    // Generate 32 bytes of deterministic randomness for Dilithium
    final seed = await key!.rand!.generate(32);
    
    // Generate key pair
    _keyPair = MlDsa65.keygen(seed);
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
  Future<Uint8List> sign(Uint8List msgHash) async {
    if (_keyPair == null) {
      throw StateError('Private key not available');
    }

    return MlDsa65.sign(msgHash, _keyPair!.secretKey);
  }

  @override
  Future<void> verify(Uint8List msgHash, Uint8List signature) async {
    if (pk == null) {
      throw StateError('Public key not available');
    }

    final isValid = MlDsa65.verify(msgHash, signature, pk!);
    if (!isValid) {
      throw Exception('Signature verification failed');
    }
  }
}
