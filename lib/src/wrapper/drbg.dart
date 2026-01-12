import 'dart:typed_data';
import 'hash.dart';
import 'hmac.dart';
import '../utils/utils.dart';

/// HMAC-DRBG (Deterministic Random Bit Generator)
/// 
/// Implements NIST SP 800-90A HMAC_DRBG for deterministic random number generation.
/// This is critical for reproducible key derivation from the same seed.
class Drbg {
  final String _algo;
  final int _outLen;
  final int _minEntropy;
  
  late List<int> _k;
  late List<int> _v;
  int _reseed = 1;
  final int _reseedInterval = 0x1000000000000; // 2^48

  Drbg._(this._algo, this._outLen, this._minEntropy);

  /// Create and initialize a DRBG instance
  static Future<Drbg> create(
    String algo,
    Uint8List entropy,
    Uint8List nonce, [
    Uint8List? pers,
  ]) async {
    final algoInfo = Hash.get(algo);
    final drbg = Drbg._(
      algo,
      algoInfo.outSize,
      algoInfo.hmacStrength,
    );
    await drbg._init(entropy, nonce, pers);
    return drbg;
  }

  Future<void> _init(Uint8List entropy, Uint8List nonce, [Uint8List? pers]) async {
    final entropyBytes = toBytes(entropy);
    final nonceBytes = toBytes(nonce);
    final persBytes = pers != null ? toBytes(pers) : Uint8List(0);

    if (entropyBytes.length < (_minEntropy ~/ 8)) {
      throw ArgumentError(
        'Not enough entropy. Minimum is: $_minEntropy bits',
      );
    }

    // Concatenate entropy + nonce + personalization
    final seed = concatBytes([entropyBytes, nonceBytes, persBytes]);

    // Initialize K and V
    final outBytes = _outLen ~/ 8;
    _k = List<int>.filled(outBytes, 0x00);
    _v = List<int>.filled(outBytes, 0x01);

    await _update(seed);
    _reseed = 1;
  }

  HmacInstance _hmac() {
    return Hmac.create(_algo, Uint8List.fromList(_k));
  }

  Future<void> _update([Uint8List? seed]) async {
    // K = HMAC(K, V || 0x00 || seed)
    var kmac = _hmac();
    kmac.update(Uint8List.fromList(_v));
    kmac.update(Uint8List.fromList([0x00]));
    if (seed != null && seed.isNotEmpty) {
      kmac.update(seed);
    }
    _k = kmac.digest().toList();

    // V = HMAC(K, V)
    _v = _hmac().digest().toList();
    var vUpdate = _hmac();
    vUpdate.update(Uint8List.fromList(_v));
    _v = vUpdate.digest().toList();

    if (seed == null || seed.isEmpty) return;

    // K = HMAC(K, V || 0x01 || seed)
    kmac = _hmac();
    kmac.update(Uint8List.fromList(_v));
    kmac.update(Uint8List.fromList([0x01]));
    kmac.update(seed);
    _k = kmac.digest().toList();

    // V = HMAC(K, V)
    vUpdate = _hmac();
    vUpdate.update(Uint8List.fromList(_v));
    _v = vUpdate.digest().toList();
  }

  /// Reseed the DRBG with new entropy
  Future<void> reseed(Uint8List entropy, [Uint8List? add]) async {
    final entropyBytes = toBytes(entropy);
    final addBytes = add != null ? toBytes(add) : Uint8List(0);

    if (entropyBytes.length < (_minEntropy ~/ 8)) {
      throw ArgumentError(
        'Not enough entropy. Minimum is: $_minEntropy bits',
      );
    }

    await _update(concatBytes([entropyBytes, addBytes]));
    _reseed = 1;
  }

  /// Generate random bytes
  Future<Uint8List> generate(int len, [Uint8List? add]) async {
    if (_reseed > _reseedInterval) {
      throw StateError('Reseed is required');
    }

    // Optional additional data
    if (add != null && add.isNotEmpty) {
      await _update(add);
    }

    final temp = <int>[];
    while (temp.length < len) {
      final vUpdate = _hmac();
      vUpdate.update(Uint8List.fromList(_v));
      _v = vUpdate.digest().toList();
      temp.addAll(_v);
    }

    final res = Uint8List.fromList(temp.sublist(0, len));
    await _update(add);
    _reseed++;

    return res;
  }
}
