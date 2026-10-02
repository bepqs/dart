import 'dart:typed_data';
import 'key_algorithm.dart';

/// Ed448 signatures. package:cryptography no longer ships Ed448.
class Ed448Key extends KeyAlgorithm {
  @override
  String get name => 'ed448';

  @override
  bool get forDSA => true;

  @override
  Future<void> unlock() async {
    throw UnsupportedError('Ed448 is not available');
  }

  @override
  void lock() {}

  @override
  Future<Uint8List> toBuffer() async {
    if (pk == null) throw StateError('Key not unlocked');
    return pk!;
  }

  @override
  Future<void> fromBuffer(Uint8List buffer) async {
    pk = Uint8List.fromList(buffer);
  }

  @override
  Future<Uint8List> sign(Uint8List msgHash) async {
    throw UnsupportedError('Ed448 is not available');
  }

  @override
  Future<void> verify(Uint8List msgHash, Uint8List signature) async {
    throw UnsupportedError('Ed448 is not available');
  }
}