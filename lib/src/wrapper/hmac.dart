import 'dart:typed_data';
import 'package:pointycastle/pointycastle.dart';
import 'package:hashlib/hashlib.dart' as hashlib;
import 'hash.dart';

/// HMAC instance interface
abstract class HmacInstance {
  void update(Uint8List data);
  Uint8List digest();
}

/// SHA-256 HMAC implementation
class _Sha256Hmac implements HmacInstance {
  final Mac _mac;
  final List<Uint8List> _chunks = [];

  _Sha256Hmac(Uint8List key) : _mac = Mac('SHA-256/HMAC') {
    _mac.init(KeyParameter(key));
  }

  @override
  void update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
  }

  @override
  Uint8List digest() {
    _mac.reset();
    for (final chunk in _chunks) {
      _mac.update(chunk, 0, chunk.length);
    }
    final out = Uint8List(_mac.macSize);
    _mac.doFinal(out, 0);
    return out;
  }
}

/// BLAKE2s-256 HMAC implementation using hashlib
class _Blake2s256Hmac implements HmacInstance {
  final hashlib.Blake2sMAC _mac = hashlib.Blake2sMAC(32);
  final Uint8List _key;
  final List<Uint8List> _chunks = [];

  _Blake2s256Hmac(Uint8List key)
      : _key = key.length <= 32
            ? Uint8List.fromList(key)
            : hashlib.Blake2s(32).convert(key).bytes;

  @override
  void update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
  }

  @override
  Uint8List digest() {
    var length = 0;
    for (final chunk in _chunks) {
      length += chunk.length;
    }
    final message = Uint8List(length);
    var offset = 0;
    for (final chunk in _chunks) {
      message.setRange(offset, offset + chunk.length, chunk);
      offset += chunk.length;
    }
    return _mac.by(_key).convert(message).bytes;
  }
}

/// KECCAK-256 HMAC implementation (manual HMAC construction)
class _Keccak256Hmac implements HmacInstance {
  static const int _blockSize = 136; // Keccak-256 block size
  final Uint8List _key;
  final List<Uint8List> _chunks = [];

  _Keccak256Hmac(Uint8List key) : _key = _processKey(key);

  static Uint8List _processKey(Uint8List key) {
    if (key.length > _blockSize) {
      return Hash.digest('keccak256', key);
    }
    if (key.length < _blockSize) {
      final paddedKey = Uint8List(_blockSize);
      paddedKey.setRange(0, key.length, key);
      return paddedKey;
    }
    return Uint8List.fromList(key);
  }

  @override
  void update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
  }

  @override
  Uint8List digest() {
    // Create inner padding (key XOR 0x36)
    final innerPad = Uint8List(_blockSize);
    for (var i = 0; i < _blockSize; i++) {
      innerPad[i] = _key[i] ^ 0x36;
    }

    // Create outer padding (key XOR 0x5c)
    final outerPad = Uint8List(_blockSize);
    for (var i = 0; i < _blockSize; i++) {
      outerPad[i] = _key[i] ^ 0x5c;
    }

    // Inner hash: H(innerPad || message)
    final innerHash = Hash.init('keccak256');
    innerHash.update(innerPad);
    for (final chunk in _chunks) {
      innerHash.update(chunk);
    }
    final innerDigest = innerHash.digest();

    // Outer hash: H(outerPad || innerDigest)
    final outerHash = Hash.init('keccak256');
    outerHash.update(outerPad);
    outerHash.update(innerDigest);

    return outerHash.digest();
  }
}

/// HMAC wrapper providing unified interface
class Hmac {
  /// Create an HMAC instance for the given algorithm and key
  static HmacInstance create(String algo, Uint8List key) {
    final algorithm = HashAlgorithm.fromString(algo);
    switch (algorithm) {
      case HashAlgorithm.sha256:
        return _Sha256Hmac(key);
      case HashAlgorithm.blake2s256:
        return _Blake2s256Hmac(key);
      case HashAlgorithm.keccak256:
        return _Keccak256Hmac(key);
    }
  }

  /// Compute HMAC in one shot
  static Uint8List compute(String algo, Uint8List key, Uint8List data) {
    final hmac = create(algo, key);
    hmac.update(data);
    return hmac.digest();
  }
}
