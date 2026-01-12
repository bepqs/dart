import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';
import 'key_algorithm.dart';

/// X25519 key exchange algorithm
class X25519Key extends KeyAlgorithm {
  @override
  String get name => 'x25519';

  @override
  bool get forDH => true;

  SimpleKeyPair? _keyPair;

  @override
  Future<void> unlock() async {
    if (key?.rand == null) {
      throw StateError('DRBG not initialized');
    }

    // Generate 32 bytes of deterministic randomness
    final privateKeyBytes = await key!.rand!.generate(32);
    
    // Create key pair from seed
    final algorithm = X25519();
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
    // Create a key pair with only the public key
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

    final algorithm = X25519();
    final remotePublicKey = SimplePublicKey(
      destination.pk!,
      type: KeyPairType.x25519,
    );

    final sharedSecret = await algorithm.sharedSecretKey(
      keyPair: _keyPair!,
      remotePublicKey: remotePublicKey,
    );

    final secretBytes = await sharedSecret.extractBytes();
    return Uint8List.fromList(secretBytes);
  }
}
