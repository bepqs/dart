import 'dart:typed_data';
import '../third_party/x448/backend_pure.dart' as x448;
import 'key_algorithm.dart';

/// X448 key exchange, as `x448.js`: 56 DRBG bytes are the private key.
/// package:cryptography does not ship X448; see lib/src/third_party/x448.
class X448Key extends KeyAlgorithm {
  @override
  String get name => 'x448';

  @override
  bool get forDH => true;

  Uint8List? _privateKey;

  @override
  Future<void> unlock() async {
    if (key?.rand == null) {
      throw StateError('DRBG not initialized');
    }
    _privateKey = await key!.rand!.generate(56);
    pk = x448.backendPublicKey(_privateKey!);
  }

  @override
  void lock() {
    _privateKey = null;
  }

  @override
  Future<Uint8List> toBuffer() async {
    if (pk == null) throw StateError('Key not unlocked');
    return pk!;
  }

  @override
  Future<void> fromBuffer(Uint8List buffer) async {
    pk = Uint8List.fromList(buffer);
    _privateKey = null;
  }

  @override
  Future<Uint8List> derive(KeyAlgorithm destination) async {
    if (_privateKey == null) {
      throw StateError('Private key not available');
    }
    if (destination.pk == null) {
      throw StateError('Destination public key not available');
    }
    return x448.backendSharedSecret(privateKey: _privateKey!, peerPublicKey: destination.pk!);
  }
}
