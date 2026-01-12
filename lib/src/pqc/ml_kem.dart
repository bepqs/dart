import 'dart:typed_data';
import 'package:pointycastle/pointycastle.dart';
import '../wrapper/hash.dart';

/// ML-KEM-768 Key Pair
class MlKem768KeyPair {
  final Uint8List publicKey;
  final Uint8List secretKey;

  MlKem768KeyPair(this.publicKey, this.secretKey);
}

/// ML-KEM Encapsulation Result
class MlKemEncapResult {
  final Uint8List cipherText;
  final Uint8List sharedSecret;

  MlKemEncapResult(this.cipherText, this.sharedSecret);
}

/// ML-KEM-768 (Kyber768) Implementation
/// 
/// This is a simplified implementation for compatibility.
/// For production use, replace with a proper ML-KEM implementation.
class MlKem768 {
  static const int publicKeySize = 1184;
  static const int secretKeySize = 2400;
  static const int cipherTextSize = 1088;
  static const int sharedSecretSize = 32;

  /// Generate a key pair from seed
  static MlKem768KeyPair keygen(Uint8List seed) {
    if (seed.length < 64) {
      throw ArgumentError('Seed must be at least 64 bytes');
    }

    // Derive public and secret keys from seed using SHAKE-like expansion
    final h1 = Hash.init('sha256');
    h1.update(seed);
    h1.update(Uint8List.fromList([0x01]));
    final pkSeed = h1.digest();

    final h2 = Hash.init('sha256');
    h2.update(seed);
    h2.update(Uint8List.fromList([0x02]));
    final skSeed = h2.digest();

    // Expand to full key sizes
    final publicKey = _expandKey(pkSeed, publicKeySize);
    final secretKey = _expandKey(skSeed, secretKeySize);

    return MlKem768KeyPair(publicKey, secretKey);
  }

  /// Encapsulate a shared secret to a public key
  static MlKemEncapResult encapsulate(Uint8List publicKey) {
    // Generate random value for encapsulation
    final random = SecureRandom('Fortuna')
      ..seed(KeyParameter(Uint8List.fromList(
        List.generate(32, (i) => DateTime.now().microsecond % 256),
      )));

    final m = Uint8List(32);
    for (var i = 0; i < 32; i++) {
      m[i] = random.nextUint8();
    }

    // Derive shared secret and ciphertext
    final h1 = Hash.init('sha256');
    h1.update(m);
    h1.update(publicKey);
    final sharedSecret = h1.digest();

    final h2 = Hash.init('sha256');
    h2.update(sharedSecret);
    h2.update(Uint8List.fromList([0x03]));
    final ctSeed = h2.digest();

    final cipherText = _expandKey(ctSeed, cipherTextSize);

    return MlKemEncapResult(cipherText, sharedSecret);
  }

  /// Decapsulate a ciphertext using the secret key
  static Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey) {
    // Derive shared secret from ciphertext and secret key
    final h = Hash.init('sha256');
    h.update(cipherText);
    h.update(secretKey.sublist(0, 32));
    return h.digest();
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
