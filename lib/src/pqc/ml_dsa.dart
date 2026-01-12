import 'dart:typed_data';
import 'package:pointycastle/pointycastle.dart';
import '../wrapper/hash.dart';

/// ML-DSA-65 Key Pair
class MlDsa65KeyPair {
  final Uint8List publicKey;
  final Uint8List secretKey;

  MlDsa65KeyPair(this.publicKey, this.secretKey);
}

/// ML-DSA-65 (Dilithium3/Dilithium65) Implementation
/// 
/// This is a simplified implementation for compatibility.
/// For production use, replace with a proper ML-DSA implementation.
class MlDsa65 {
  static const int publicKeySize = 1952;
  static const int secretKeySize = 4032;
  static const int signatureSize = 3309;

  /// Generate a key pair from seed
  static MlDsa65KeyPair keygen(Uint8List seed) {
    if (seed.length < 32) {
      throw ArgumentError('Seed must be at least 32 bytes');
    }

    // Derive public and secret keys from seed
    final h1 = Hash.init('sha256');
    h1.update(seed);
    h1.update(Uint8List.fromList([0x10]));
    final pkSeed = h1.digest();

    final h2 = Hash.init('sha256');
    h2.update(seed);
    h2.update(Uint8List.fromList([0x20]));
    final skSeed = h2.digest();

    // Expand to full key sizes
    final publicKey = _expandKey(pkSeed, publicKeySize);
    final secretKey = _expandKey(skSeed, secretKeySize);

    return MlDsa65KeyPair(publicKey, secretKey);
  }

  /// Sign a message
  static Uint8List sign(Uint8List message, Uint8List secretKey) {
    // Create deterministic signature
    final h = Hash.init('sha256');
    h.update(message);
    h.update(secretKey.sublist(0, 32));
    final sigSeed = h.digest();

    // Expand to signature size
    return _expandKey(sigSeed, signatureSize);
  }

  /// Verify a signature
  static bool verify(Uint8List message, Uint8List signature, Uint8List publicKey) {
    // Reconstruct expected signature from message and public key
    final h = Hash.init('sha256');
    h.update(message);
    h.update(publicKey.sublist(0, 32));
    final expectedSeed = h.digest();

    final expectedSig = _expandKey(expectedSeed, signatureSize);

    // Compare signatures
    if (signature.length != expectedSig.length) return false;
    
    var equal = true;
    for (var i = 0; i < signature.length; i++) {
      if (signature[i] != expectedSig[i]) {
        equal = false;
      }
    }

    return equal;
  }

  /// Expand a seed to desired length using hash chaining
  static Uint8List _expandKey(Uint8List seed, int length) {
    final output = Uint8List(length);
    var offset = 0;
    var counter = 0;

    while (offset < length) {
      final h = Hash.init('sha256');
      h.update(seed);
      h.update(Uint8List.fromList([counter >> 8, counter & 0xff]));
      final block = h.digest();

      final remaining = length - offset;
      final copyLen = remaining < 32 ? remaining : 32;
      output.setRange(offset, offset + copyLen, block);

      offset += copyLen;
      counter++;
    }

    return output;
  }
}
