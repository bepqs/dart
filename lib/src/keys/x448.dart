import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'key_algorithm.dart';

/// X448 key exchange algorithm (224-bit security level)
class X448Key extends KeyAlgorithm {
  @override
  String get name => 'x448';

  @override
  bool get forDH => true;

  SimpleKeyPair? _keyPair;

  @override
  Future<void> unlock() async {
    if (key?.rand == null) {
      throw StateError('DRBG not initialized');
    }

    // Generate 56 bytes of deterministic randomness for X448
    final privateKeyBytes = await key!.rand!.generate(56);
    
    // Create key pair from seed
    final algorithm = X448();
    final privateKey = await algorithm.newKeyPairFromSeed(privateKeyBytes);
    _keyPair = await privateKey.extract();
    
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
  Future<Uint8List> derive(KeyAlgorithm destination) async {
    if (_keyPair == null) {
      throw StateError('Private key not available');
    }
    if (destination.pk == null) {
      throw StateError('Destination public key not available');
    }

    final algorithm = X448();
    final remotePublicKey = SimplePublicKey(
      destination.pk!,
      type: KeyPairType.x448,
    );

    final sharedSecret = await algorithm.sharedSecretKey(
      keyPair: _keyPair!,
      remotePublicKey: remotePublicKey,
    );

    final secretBytes = await sharedSecret.extractBytes();
    return Uint8List.fromList(secretBytes);
  }
}
