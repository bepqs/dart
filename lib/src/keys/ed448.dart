import 'dart:typed_data';
import '../third_party/ed448/ed448.dart' as ed448;
import 'key_algorithm.dart';

/// Ed448 signatures, as `ed448.js`: 57 DRBG bytes are the private key, and
/// signatures are RFC 8032 Ed448 with an empty context (114 bytes).
/// package:cryptography does not ship Ed448; see lib/src/third_party/ed448.
class Ed448Key extends KeyAlgorithm {
  @override
  String get name => 'ed448';

  @override
  bool get forDSA => true;

  Uint8List? _privateKey;

  @override
  Future<void> unlock() async {
    if (key?.rand == null) {
      throw StateError('DRBG not initialized');
    }
    _privateKey = await key!.rand!.generate(57);
    pk = Uint8List.fromList(ed448.secretToPublic(_privateKey!));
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
  Future<Uint8List> sign(Uint8List msgHash) async {
    if (_privateKey == null) {
      throw StateError('Private key not available');
    }
    return Uint8List.fromList(ed448.sign(_privateKey!, msgHash));
  }

  @override
  Future<void> verify(Uint8List msgHash, Uint8List signature) async {
    if (pk == null) {
      throw StateError('Public key not available');
    }
    if (signature.length != 114 || !ed448.verify(pk!, msgHash, signature)) {
      throw Exception('Signature verification failed');
    }
  }
}
