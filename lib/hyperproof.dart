/// Hyperproof - Post-Quantum Cryptography Library for Dart
///
/// A comprehensive cryptographic library designed for the post-quantum era.
/// Combines classical ECC algorithms with post-quantum cryptography.
library hyperproof;

// Configuration
export 'src/config.dart';

// Core components
export 'src/hybrid_key.dart';
export 'src/keys.dart';
export 'src/keyslot.dart';
export 'src/block.dart';
export 'src/pin.dart';

// Wallets
export 'src/wallet/machine_wallet.dart';
export 'src/wallet/user_wallet.dart';

// Wrappers (for advanced usage)
export 'src/wrapper/hash.dart';
export 'src/wrapper/hmac.dart';
export 'src/wrapper/cipher.dart';
export 'src/wrapper/kdf.dart';
export 'src/wrapper/kxf.dart';
export 'src/wrapper/rng.dart';
export 'src/wrapper/drbg.dart';

// Utils
export 'src/utils/utils.dart';

// Key algorithms (for advanced usage)
export 'src/keys/key_algorithm.dart';
export 'src/keys/x25519.dart';
export 'src/keys/ed25519.dart';
export 'src/keys/x448.dart';
export 'src/keys/ed448.dart';
export 'src/keys/kyber768.dart';
export 'src/keys/dilithium65.dart';
