import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'key_algorithm.dart';

/// Ed448 digital signature algorithm (224-bit security level)
class Ed448Key extends KeyAlgorithm {
  @override
  String get name => 'ed448';

  @override
  bool get forDSA => true;

  SimpleKeyPair? _keyPair;

  @override
  Future<void> unlock() async {
    if (key?.rand == null) {
      throw StateError('DRBG not initialized');
    }

    // Generate 57 bytes of deterministic randomness for Ed448
    final seed = await key!.rand!.generate(57);
    
    // Create key pair from seed
    final algorithm = Ed448();
    final keyPair = await algorithm.newKeyPairFromSeed(seed);
    _keyPair = await keyPair.extract();
    
    final publicKey = await _keyPair!.extractPublicKey();
    pk = Uint8List.fromList(publicKey.bytes);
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

    final algorithm = Ed448();
    final signature = await algorithm.sign(msgHash, keyPair: _keyPair!);
    
    return Uint8List.fromList(signature.bytes);
  }

  @override
  Future<void> verify(Uint8List msgHash, Uint8List signature) async {
    if (pk == null) {
      throw StateError('Public key not available');
    }

    final algorithm = Ed448();
    final publicKey = SimplePublicKey(pk!, type: KeyPairType.ed448);
    
    final sig = Signature(signature, publicKey: publicKey);
    final isValid = await algorithm.verify(msgHash, signature: sig);
    
    if (!isValid) {
      throw Exception('Signature verification failed');
    }
  }
}
