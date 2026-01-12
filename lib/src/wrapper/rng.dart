import 'dart:math';
import 'dart:typed_data';

/// Secure Random Number Generator wrapper
class Rng {
  static final Random _secureRandom = Random.secure();

  /// Generate cryptographically secure random bytes
  static Uint8List generate(int length) {
    final bytes = Uint8List(length);
    for (var i = 0; i < length; i++) {
      bytes[i] = _secureRandom.nextInt(256);
    }
    return bytes;
  }

  /// Generate a random integer in range [0, max)
  static int nextInt(int max) {
    return _secureRandom.nextInt(max);
  }

  /// Generate a random double in range [0.0, 1.0)
  static double nextDouble() {
    return _secureRandom.nextDouble();
  }

  /// Generate a random boolean
  static bool nextBool() {
    return _secureRandom.nextBool();
  }
}
