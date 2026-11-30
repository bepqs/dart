<p align="center">
  <img src="data/logo.png" alt="BePQS Logo" width="400">
</p>

<h1 align="center">BePQS Dart</h1>

<p align="center">
  <strong>Post-Quantum Cryptography Library for Dart</strong>
</p>

<p align="center">
  <a href="#installation">Installation</a> •
  <a href="#features">Features</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#api-reference">API Reference</a> •
  <a href="#cryptographic-algorithms">Algorithms</a> •
  <a href="#examples">Examples</a>
</p>

---

## TL;DR

```bash
# Add to pubspec.yaml
dart pub add bepqs

# Run tests
dart test
```

---

## About

**BePQS Dart** is the Dart implementation of the BePQS cryptographic library, designed for the post-quantum era. It provides a complete suite of tools for secure key management, encryption, digital signatures, and access control — all while being resistant to attacks from both classical and quantum computers.

HybridKey version 22 combines X25519 and Ed25519 with ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204). ML-DSA signatures are deterministic: the hedged seed is 32 zero bytes, which is what `@noble/post-quantum` 0.2.1 does when `ml_dsa65.sign` is called without a random value. That is the noble build Node bepqs 1.3.2 uses.

Given the same key name and IRV, a version 22 public export, a HybridSign over a message hash, and a Block version 11 KEY-mode ciphertext match Node bepqs 1.3.2. So do versions 10–13 (X25519 + X448 + Ed448 + Ed25519): X448 and Ed448 are pure-Dart code copied from x448_dart and flutter_ed448 (`lib/src/third_party/`, licences in `LICENSE`), checked against the RFC 7748 and RFC 8032 vectors. That code is not constant-time. It runs on secret data when a version 10–13 key is derived, signs (Ed448) or agrees on a secret (X448). Unlocking derives every listed key, as keys.js does, and every wallet Kipmi ID makes lists version 12 world keys, so it runs at each unlock of such a wallet.

## Features

| Feature | Description |
|---------|-------------|
| **Hybrid Keys** | Combines classical ECC with post-quantum algorithms for quantum-resistant cryptography |
| **User Wallets** | Password-protected wallets with multiple keyslots for human users |
| **Machine Wallets** | Secret-based wallets designed for automated systems and services |
| **Keyslots** | Flexible access control mechanism for sharing secrets between entities |
| **Block Cipher** | End-to-end encrypted message blocks with optional signatures |
| **PIN System** | PIN-based authentication using memory-hard KDFs |
| **Pure Dart** | Native Dart implementation for Flutter and server-side apps |

## Installation

### pubspec.yaml

```yaml
dependencies:
  bepqs: ^1.0.0
```

### Install dependencies

```bash
dart pub get
```

## Quick Start

### Basic Import

```dart
import 'package:bepqs/bepqs.dart';

// Available classes
MachineWallet machineWallet;  // Machine wallet management
UserWallet userWallet;        // User wallet management
HybridKey hybridKey;          // Hybrid cryptographic keys
Keyslot keyslot;              // Access control keyslots
Block block;                  // Block encryption
Pin pin;                      // PIN authentication
```

### Create a Machine Wallet

```dart
import 'package:bepqs/bepqs.dart';

Future<void> main() async {
  // Create a new machine wallet
  final wallet = MachineWallet();
  await wallet.create();
  
  // Derive a hybrid key
  final key = await wallet.keys.unlock('my-key-name');
  
  // Lock the wallet with a secret
  final secret = await wallet.lock();
  
  // Export the wallet
  final buffer = await wallet.toBuffer();
  
  print('Wallet created!');
  print('Key ID: ${key.id}');
}
```

### Create a User Wallet with Password

```dart
import 'package:bepqs/bepqs.dart';

Future<void> main() async {
  // Create a new user wallet
  final wallet = UserWallet();
  await wallet.create();
  
  // Add a password to the wallet
  await wallet.addPassword('my-secure-password');
  
  // Derive keys
  final key = await wallet.keys.unlock('main');
  
  // Lock the wallet
  await wallet.lock();
  
  // Later, unlock with password
  await wallet.unlock('my-secure-password');
  
  print('User wallet ready!');
}
```

### End-to-End Encryption

```dart
import 'package:bepqs/bepqs.dart';

Future<void> main() async {
  // Create sender wallet
  final sender = MachineWallet();
  await sender.create();
  final senderKey = await sender.keys.unlock('main');
  
  // Create receiver wallet
  final receiver = MachineWallet();
  await receiver.create();
  final receiverKey = await receiver.keys.unlock('main');
  
  // Encrypt a message
  final cipher = Block();
  cipher.setEmitter(senderKey);
  cipher.setReceiver(receiverKey);
  
  final message = 'Hello, quantum-safe world!';
  final ciphertext = await cipher.encrypt(
    Uint8List.fromList(message.codeUnits),
    true, // sign
  );
  
  // Decrypt the message
  final decipher = Block();
  decipher.setEmitter(senderKey);
  decipher.setReceiver(receiverKey);
  
  final plaintext = await decipher.decrypt(ciphertext, true);
  
  print('Decrypted: ${String.fromCharCodes(plaintext)}');
}
```

### Keyslot Access Control

```dart
import 'package:bepqs/bepqs.dart';

Future<void> main() async {
  // Create wallets for two users
  final alice = MachineWallet();
  await alice.create();
  final aliceKey = await alice.keys.unlock('main');
  
  final bob = MachineWallet();
  await bob.create();
  final bobKey = await bob.keys.unlock('main');
  
  // Create a keyslot (shared secret container)
  final vault = Keyslot();
  await vault.generate();
  
  // Allow Alice access
  await vault.allow(aliceKey);
  
  // Allow Bob access
  await vault.allow(bobKey);
  
  // Derive a shared key from the keyslot
  final sharedKey = await vault.getKey('encryption-key');
  
  // Export the keyslot
  final keyslotBuffer = await vault.toBuffer();
  
  // Bob can unlock the keyslot with his key
  final bobVault = Keyslot();
  await bobVault.fromBuffer(keyslotBuffer);
  await bobVault.unlock(bobKey);
  
  final bobSharedKey = await bobVault.getKey('encryption-key');
  
  // Both keys are identical!
  print('Keys match: ${sharedKey == bobSharedKey}');
}
```

## API Reference

### Machine Wallet

```dart
final wallet = MachineWallet();

// Methods
await wallet.create(version);        // Create new wallet
await wallet.save(secret);           // Save wallet state
await wallet.lock(secret);           // Lock wallet (returns secret)
await wallet.unlock(secret);         // Unlock wallet with secret
await wallet.toBuffer();             // Serialize to buffer
await wallet.fromBuffer(buffer);     // Deserialize from buffer
await wallet.getSecret();            // Get plaintext secret
await wallet.setSecret(buffer);      // Set plaintext secret
wallet.explain();                    // Get human-readable info

// Key management
await wallet.keys.unlock(name, version);   // Derive/unlock a key
wallet.keys.get(name, version);            // Get existing key
wallet.keys.remove(name, version);         // Remove a key
wallet.keys.best();                        // Get highest priority key
wallet.keys.agreement(receiver);           // Find compatible key pair
```

### User Wallet

```dart
final wallet = UserWallet();

// addPassword, searchPassword and unlock each run Argon2id once (128 MiB,
// synchronous): run them off the UI isolate in an app. Isolate.run copies the
// wallet, so return it from the closure and use the returned one:
//   wallet = await Isolate.run(() async { await wallet.unlock(pw); return wallet; });
// unlock throws a StateError for a wrong password, an ArgumentError for an empty one.

// Methods
await wallet.create(version);              // Create new wallet
await wallet.addPassword(password);        // Add a password slot (the same password replaces its slot)
await wallet.addPasswordBytes(bytes);      // Add raw bytes as a password (a passkey PRF output)
wallet.removePassword(id);                 // Remove a password slot
await wallet.searchPassword(password);     // The id of the password's slot, or null
wallet.passwordCount;                      // Number of password slots
await wallet.save();                       // Store the key list, before toBuffer
await wallet.lock();                       // Lock wallet
await wallet.unlock(password);             // Unlock with password
await wallet.unlockBytes(bytes);           // Unlock with raw bytes
await wallet.toBuffer();                   // Serialize
await wallet.fromBuffer(buffer);           // Deserialize

// Key management (same as MachineWallet). A key is derived from its full
// name hyperproofK<version>://<name>:<position>, and the wallet stores the
// list of names encrypted under a hash of the IRV, as keys.js does.
await wallet.keys.unlock(name, version, position);
await wallet.keys.generateWorldKeys();     // World keys, in the group _wk
wallet.keys.entries;                       // Every listed key
await wallet.keys.getPublic(group);        // KEY_PUBLIC message (group optional)
```

### Hybrid Key

```dart
final key = HybridKey();

// Methods
await key.unlock(nonce, irv, version);     // Derive key from entropy
key.lock();                                // Lock key material
await key.toBuffer();                      // Export public key
await key.fromBuffer(buffer);              // Import public key
await key.sign(messageHash);               // Sign a message
await key.verify(messageHash, signature);  // Verify a signature
await key.encap(receiver, ctr, noPublic);  // Encapsulate secret
await key.decap(source, capsule, ctr);     // Decapsulate secret
key.explain();                             // Get human-readable info

// Properties
key.id                                     // Key identifier
key.config                                 // Key configuration
```

### Block Cipher

```dart
final cipher = Block(version);

// Methods
cipher.setEmitter(key);                    // Set sender key
cipher.setReceiver(key);                   // Set receiver key
await cipher.encrypt(plaintext, sign);     // Encrypt message
await cipher.decrypt(ciphertext, verify);  // Decrypt message
```

### Keyslot

```dart
final slot = Keyslot(withPublic: false);

// Methods
await slot.generate(version);              // Generate new keyslot
await slot.allow(key);                     // Grant access to a key
slot.revoke(key);                          // Revoke access
await slot.unlock(key);                    // Unlock with authorized key
slot.lock();                               // Lock keyslot
await slot.getKey(name);                   // Derive symmetric key
slot.findAccess(keys, doBreak: false);     // Find authorized keys
await slot.toBuffer();                     // Serialize
await slot.fromBuffer(buffer);             // Deserialize

// Properties
slot.id                                    // Keyslot identifier
slot.secret                                // Keyslot secret (when unlocked)
```

### PIN

```dart
final p = Pin(wallet);                     // wallet is optional: its IRV is mixed in

// Methods
await p.generate(pin, context, version);   // Generate PIN auth
await p.unlock(pin, context);              // Derive the key (a wrong PIN shows when decryption fails)
p.lock();                                  // Clear secret
p.toBuffer();                              // Serialize
p.fromBuffer(buffer);                      // Deserialize
p.toPinBlock();                            // A PinBlock with a copy of the keys (unlock first)

// PinBlock is a Pin that encrypts: a Block with the PIN as emitter or
// receiver, as pinBlock in pin.js (Kipmi ID keeps recovery keys this way)
final pb = p.toPinBlock();                 // or PinBlock(wallet) and generate()
await pb.encrypt(plaintext, version);
await pb.decrypt(ciphertext);
```

## Cryptographic Algorithms

### Key Exchange & Encapsulation

| Algorithm | Type | Security Level | Post-Quantum |
|-----------|------|----------------|--------------|
| X25519 | ECDH | 128-bit | No |
| X448 | ECDH | 224-bit | No (vendored, not constant-time) |
| ML-KEM-768 (FIPS 203) | KEM | 192-bit | Yes |

### Digital Signatures

| Algorithm | Type | Security Level | Post-Quantum |
|-----------|------|----------------|--------------|
| Ed25519 | EdDSA | 128-bit | No |
| Ed448 | EdDSA | 224-bit | No (vendored, not constant-time) |
| ML-DSA-65 (FIPS 204) | Lattice | 192-bit | Yes |

### Symmetric Encryption

| Algorithm | Key Size | Mode |
|-----------|----------|------|
| AES-256-GCM | 256-bit | AEAD |

### Hash Functions

| Algorithm | Output | Use Case |
|-----------|--------|----------|
| SHA-256 | 256-bit | General purpose |
| BLAKE2s-256 | 256-bit | Fast, secure (default) |
| KECCAK-256 | 256-bit | Ethereum compatible |

### Key Derivation

| Algorithm | Type | Use Case |
|-----------|------|----------|
| Argon2id | Memory-hard KDF | Password hashing |
| `hkdf` KXF | HMAC(salt, ikm) | Same construction as Node bepqs, not RFC 5869 |

## Configuration Versions

BePQS uses versioned configurations for cryptographic agility:

### Wallet Versions (10-12)
- **v10**: SHA-256, AES-256-GCM
- **v11**: BLAKE2s-256, AES-256-GCM (default)
- **v12**: KECCAK-256, AES-256-GCM

### Key Versions

**Non-PQC (10-13):**
- **v10-13**: X25519 + X448 + Ed448 + Ed25519

**Post-Quantum (20-23):**
- **v20-23**: X25519 + Kyber768 + Ed25519 + Dilithium65

Default: **v22** (BLAKE2s-256, PQC, highest priority)

## Project Structure

```
dart/
├── lib/
│   ├── bepqs.dart              # Main entry point
│   └── src/
│       ├── config.dart              # Version configurations
│       ├── hybrid_key.dart          # Hybrid key implementation
│       ├── keys.dart                # Key management
│       ├── keyslot.dart             # Keyslot access control
│       ├── block.dart               # Block cipher
│       ├── pin.dart                 # PIN authentication
│       ├── keys/                    # Key algorithm implementations
│       ├── wallet/                  # Wallet implementations
│       ├── wrapper/                 # Cryptographic primitives
│       ├── utils/                   # Utility functions
│       └── proto/                   # Protocol serialization
├── test/                            # Test suite
├── pubspec.yaml                     # Package configuration
└── README.md                        # This file
```

## Changes from 1.0.0

These bring the user wallet, the key list and the PIN in line with Node bepqs 1.3.2 (the library Kipmi ID's web uses), so a Dart app can open, change and save the wallets the web makes.

Breaking:

- **Key list.** `Keys.lockList()` and `toWalletKeys()` return a `proto.WalletKeys` (the encrypted `keys.js` list), and `unlockList()` takes one. A list written by 1.0.0 (plain names in the cipher field, as 1.0.0's `MachineWallet` saved it) no longer decrypts, so `MachineWallet.unlock()` and `setSecret()` (and `UserWallet.setSecret()`) throw on a wallet saved by 1.0.0 with keys. As in `keys.js`, `lockList()` now empties `keys.list` and `unlockList()` replaces it (1.0.0 kept the locked keys listed and added to them).
- **Key derivation.** `Keys.unlock(name, version, position)` derives from the full name `hyperproofK<version>://<name>:<position>`, as `keys.js`; 1.0.0 derived a different key from the bare name. `HybridKey.unlock()` and `secretFor()` are unchanged. `Keys.unlock()` refuses an unknown version instead of falling back to the default one.
- **World keys** go in the group `_wk` (1.0.0: `main`).
- **PIN.** `Pin` derives and `PinBlock` encrypts as `pin.js`, so PIN blocks made by 1.0.0 no longer open. `PinBlock` is a `Pin` that takes an optional wallet; `PinBlock(pin)` throws: use `pin.toPinBlock()`.
- **Argon2id** refuses an empty password, as hash-wasm does (a salt under 8 bytes was already refused).
- **`MachineWallet.fromBuffer()`** leaves `name` null when the wallet has none (1.0.0 set `''`). `Keys.remove()` returns whether it removed a key, and `generateWorldKeys([group])` returns the versions it created.
- **Strings** are UTF-8 in `toBytes()` and `Keyslot.getKey()` (1.0.0 used UTF-16 code units, so non-ASCII text gave other bytes).

Not breaking: `UserWallet` password slots now follow `userWallet.js`; 1.0.0's `addPassword()` always threw, so no 1.0.0 slot exists.

New: Argon2id in Flutter apps; `addPasswordBytes()`, `searchPasswordBytes()` and `unlockBytes()` (passkey PRF outputs); `passwordCount` and `UserWallet.maxPasswords`; `UserWallet.save()`; a `position` on `Keys.unlock()`, `get()` and `remove()`; a group for `generateWorldKeys()`; `Keys.getPublic()`, `Keys.groupOf()` and `Keys.entries`; `HybridKey.revoked`; `Pin.compute()`; key versions 10–13 (X448 and Ed448).

## Interop and vectors

Node bepqs must be exactly 1.3.2. From `tool/interop`:

```bash
npm install
node gen-vectors.js
```

`node gen-vectors.js` writes `test/vectors/interop-node-1.3.2.json` (public exports, one HybridSign over a fixed SHA-256 digest, and Block version 11 KEY mode, signed and unsigned, from key A to key B). `dart test test/interop_test.dart` checks those bytes, opens the Node blocks, and writes `test/vectors/dart-interop-out.json`. Check the Dart output with:

```bash
node tool/interop/verify-dart.js test/vectors/dart-interop-out.json
```

The other generators work the same way: each writes a `test/vectors/*-node-1.3.2.json` file for one test. Where Node checks Dart's output too, the test writes `test/vectors/dart-<name>-out.json`, and `node tool/interop/verify-dart-<name>.js test/vectors/dart-<name>-out.json` checks it.

| Generator | Vectors | Test | Node checks Dart's output |
|---|---|---|---|
| `gen-kdf.js` | Argon2id over fixed passwords and salts | `kdf_test.dart` | – |
| `gen-keyslot-keys.js` | keyslot `getKey` over ASCII and non-ASCII names | `keyslot_key_test.dart` | – |
| `gen-user-wallet-passwords.js` | user wallets with password slots: ASCII, non-ASCII, raw bytes | `user_wallet_password_test.dart` | `verify-dart-user-wallet.js` |
| `gen-wallet-key-list.js` | a wallet whose key list keys.js wrote, with every public key | `wallet_key_list_test.dart` | `verify-dart-wallet-keys.js` |
| `gen-pin-blocks.js` | PIN blocks from recovery phrases (English, Japanese, a context, wallet-bound) | `pin_block_interop_test.dart` | `verify-dart-pin-blocks.js` |
| `gen-key-public.js` | what `getPublic()` publishes, for all keys and per group | `key_public_test.dart` | – |
| `gen-curve448.js` | Ed448 and X448 from `@noble/curves`, key versions 10–13, a version 12 HybridSign and Block | `curve448_interop_test.dart` | `verify-dart-curve448.js` |
| `gen-key-secrets.js` | `secretFor` for every version | `key_secret_test.dart` | – |
| `gen-wallet-keys.js` | key lists keys.js wrote (user and machine wallets) | `wallet_keys_test.dart` | – |

Wallets, PIN blocks and blocks use random IVs, so each run writes different, equally valid vectors.

Known-answer tests from the RFCs: `test/curve448_rfc_test.dart` checks X448 against RFC 7748 and Ed448 against RFC 8032 (vectors copied into `test/vectors/rfc-curve448.json`), and `test/kdf_test.dart` checks the Argon2id implementation against RFC 9106.

NIST ACVP subsets in `test/vectors/` are the first 10 ML-KEM-768 and ML-DSA-65 cases of each group from [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) `gen-val/json-files` (`ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`, `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`). They cover key generation, encapsulation and decapsulation (including implicit rejection), key checks, external and internal signing, HashML-DSA pre-hash, and external μ. Regenerate them only from those files; do not commit the full projections.

`dart run tool/bench.dart` prints mean ML-KEM-768 and ML-DSA-65 timings.

## Testing

```bash
# Run all tests
dart test

# Run specific test file
dart test test/hybrid_key_test.dart

# Run with coverage
dart test --coverage=coverage
```

## Protocol Buffers

The library uses Protocol Buffers for binary serialization, ensuring compatibility with hpjs and hpc implementations.

### Regenerating Protobuf Files

If you need to regenerate the protobuf Dart files after modifying `packet.proto`:

```bash
# 1. Install protoc (Protocol Buffers compiler)
# macOS
brew install protobuf

# Ubuntu/Debian
sudo apt install protobuf-compiler

# 2. Install the Dart protoc plugin
dart pub global activate protoc_plugin

# 3. Add the plugin to your PATH (if not already done)
export PATH="$PATH:$HOME/.pub-cache/bin"

# 4. Regenerate the Dart files
protoc --dart_out=lib/src/proto -Ilib/src/proto lib/src/proto/packet.proto
```

### Generated Files

After running protoc, the following files will be generated:

```
lib/src/proto/
├── packet.proto       # Source schema
├── packet.pb.dart     # Generated message classes
└── packet.pbenum.dart # Generated enums
```

> **Note**: Do not manually edit the generated `.pb.dart` files. Always modify `packet.proto` and regenerate.

## Security Considerations

1. **Secret Management**: Always securely store wallet secrets. Use `lock()` when not in use.

2. **Password Strength**: User wallet passwords should be strong. The library uses Argon2id for KDF.

3. **Key Rotation**: Use versioned keys and keyslots for forward secrecy and key rotation.

4. **Post-Quantum Migration**: Start using PQC key versions (20+) for quantum-resistant security.

5. **Memory Safety**: Call `lock()` on wallets and keys when finished to clear sensitive data.

## Dependencies

- [pointycastle](https://pub.dev/packages/pointycastle) - AES-256-GCM, SHA-256, KECCAK-256
- [cryptography](https://pub.dev/packages/cryptography) - X25519, Ed25519
- X448 from [x448_dart](https://pub.dev/packages/x448_dart) 0.2.0 (MIT) and Ed448 from [flutter_ed448](https://pub.dev/packages/flutter_ed448) 0.2.1 (BSD-3-Clause), copied into `lib/src/third_party/` (see the README there)
- [hashlib](https://pub.dev/packages/hashlib) - BLAKE2s-256, Argon2id KDF (pure Dart, so it also runs in Flutter apps)

## Credits

**BePQS** is developed and maintained by:

- **Michael VERGOZ**
- **Florian DELAVY**

### Organizations

This project is brought to you by:

- **[Be-ys Corp Swiss SA](https://www.be-ys.com/)**
- **[My Swiss Keeper SA](https://myswisskeeper.com/)** — Switzerland

> **Commercial Licensing**: Be-ys Corp Swiss SA and My Swiss Keeper SA offer **dual licensing** options for organizations requiring private licenses, commercial support, or custom guarantees. Contact us for more information.

### Academic Contributions

With contributions from:

- **[ENS](https://www.ens.fr/)** (École Normale Supérieure) — France
- **[EPFL](https://www.epfl.ch/)** (École Polytechnique Fédérale de Lausanne) — Switzerland

## License

<a href="https://www.gnu.org/licenses/agpl-3.0.html">
  <img src="https://www.gnu.org/graphics/agplv3-with-text-162x68.png" alt="AGPL-3.0 License" height="50">
</a>

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.

This means:
- You can use, modify, and distribute this software
- You can use it for commercial purposes
- You must disclose source code when distributing
- You must use the same license for derivative works
- **Network use is distribution** — If you run a modified version on a server and let users interact with it, you must make the source available to them

See the [LICENSE](LICENSE) file for details or visit [gnu.org/licenses/agpl-3.0](https://www.gnu.org/licenses/agpl-3.0.html)

---

<p align="center">
  <strong>Built for the post-quantum era</strong>
</p>
