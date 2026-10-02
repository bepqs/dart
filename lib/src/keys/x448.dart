import 'dart:typed_data';
import 'key_algorithm.dart';

/// X448 key exchange. package:cryptography no longer ships X448.
class X448Key extends KeyAlgorithm {
  @override
  String get name => 'x448';

  @override
  bool get forDH => true;

  @override
  Future<void> unlock() async {
    throw UnsupportedError('X448 is not available');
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
  Future<Uint8List> derive(KeyAlgorithm destination) async {
    throw UnsupportedError('X448 is not available');
  }
}
