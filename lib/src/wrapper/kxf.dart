import 'dart:typed_data';
import 'package:pointycastle/pointycastle.dart';
import 'hash.dart';
import 'hmac.dart';
import '../utils/utils.dart';

/// Key Exchange Function (KXF) types
enum KxfAlgorithm {
  hkdf('hkdf'),
  hkh('hkh'); // Hash-Key-Hash (simple concatenation + hash)

  final String name;

  const KxfAlgorithm(this.name);

  static KxfAlgorithm fromString(String name) {
    final lower = name.toLowerCase();
    return KxfAlgorithm.values.firstWhere(
      (algo) => algo.name == lower,
      orElse: () => throw ArgumentError('Unknown KXF algorithm: $name'),
    );
  }
}

/// KXF instance interface
abstract class KxfInstance {
  void update(Uint8List data);
  Uint8List digest();
}

/// HKDF implementation
class _HkdfInstance implements KxfInstance {
  final String _hashAlgo;
  final Uint8List _salt;
  final List<Uint8List> _chunks = [];

  _HkdfInstance(this._hashAlgo, this._salt);

  @override
  void update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
  }

  @override
  Uint8List digest() {
    // Concatenate all input key material
    final ikm = concatBytes(_chunks);
    
    // HKDF Extract
    final prk = _extract(ikm);
    
    // HKDF Expand (we want 32 bytes output)
    return _expand(prk, 32);
  }

  Uint8List _extract(Uint8List ikm) {
    // PRK = HMAC-Hash(salt, IKM)
    final hmac = Hmac.create(_hashAlgo, _salt);
    hmac.update(ikm);
    return hmac.digest();
  }

  Uint8List _expand(Uint8List prk, int length) {
    final hashLen = 32; // All our hashes are 256-bit
    final n = (length + hashLen - 1) ~/ hashLen;
    
    final output = <int>[];
    Uint8List t = Uint8List(0);
    
    for (var i = 1; i <= n; i++) {
      final hmac = Hmac.create(_hashAlgo, prk);
      hmac.update(t);
      hmac.update(Uint8List.fromList([i]));
      t = hmac.digest();
      output.addAll(t);
    }
    
    return Uint8List.fromList(output.sublist(0, length));
  }
}

/// HKH (Hash-Key-Hash) implementation - simple concatenation and hash
class _HkhInstance implements KxfInstance {
  final String _hashAlgo;
  final List<Uint8List> _chunks = [];

  _HkhInstance(this._hashAlgo, Uint8List salt) {
    // Salt is included as first chunk
    _chunks.add(salt);
  }

  @override
  void update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
  }

  @override
  Uint8List digest() {
    final h = Hash.init(_hashAlgo);
    for (final chunk in _chunks) {
      h.update(chunk);
    }
    return h.digest();
  }
}

/// Key Exchange Function wrapper
class Kxf {
  /// Initialize a KXF instance
  static KxfInstance init(String kxfAlgo, String hashAlgo, Uint8List salt) {
    final algorithm = KxfAlgorithm.fromString(kxfAlgo);
    switch (algorithm) {
      case KxfAlgorithm.hkdf:
        return _HkdfInstance(hashAlgo, salt);
      case KxfAlgorithm.hkh:
        return _HkhInstance(hashAlgo, salt);
    }
  }

  /// Compute HKDF in one shot
  static Uint8List hkdf(
    String hashAlgo,
    Uint8List salt,
    Uint8List ikm,
    int length, [
    Uint8List? info,
  ]) {
    final instance = _HkdfInstance(hashAlgo, salt);
    instance.update(ikm);
    if (info != null) {
      instance.update(info);
    }
    return instance.digest();
  }
}
