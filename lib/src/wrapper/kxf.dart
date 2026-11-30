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

/// The KXF Node bepqs names "hkdf": one HMAC keyed with the salt over the
/// updates, as `kxf.js`. It is not RFC 5869 HKDF (no extract-and-expand).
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
    // Node bepqs names this KXF "hkdf", but the implementation is a single
    // HMAC(salt, concatenated updates), not RFC 5869 extract-and-expand.
    final ikm = concatBytes(_chunks);
    final hmac = Hmac.create(_hashAlgo, _salt);
    hmac.update(ikm);
    return hmac.digest();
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

  /// The "hkdf" KXF in one shot: HMAC(salt, ikm, then info), cut to
  /// [length]. Not RFC 5869 HKDF: it gives at most one hash output.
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
    final out = instance.digest();
    if (length == out.length) return out;
    if (length < out.length) return Uint8List.sublistView(out, 0, length);
    throw ArgumentError('bepqs hkdf returns ${out.length} bytes, asked for $length');
  }
}
