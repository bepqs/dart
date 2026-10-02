import 'dart:typed_data';
import 'config.dart';
import 'proto/packet.pb.dart' as proto;
import 'wrapper/hash.dart';
import 'wrapper/kdf.dart';
import 'wrapper/rng.dart';
import 'wrapper/cipher.dart';

/// PIN-based authentication
class Pin {
  /// Entity type identifier
  final String type = 'pin';
  
  /// PIN configuration
  PinVersion? config;
  
  /// Public portion (salt)
  Uint8List? public_;
  
  /// Private portion (derived key)
  Uint8List? private_;

  /// Reference to wallet (optional)
  final dynamic wallet;

  Pin([this.wallet]);

  /// Generate PIN authentication
  Future<void> generate(String pin, [Uint8List? context, int? version]) async {
    if (version != null) {
      config = Config.pinVersions[version];
    }
    config ??= Config.pinVersions[Config.pinDefaultVersion];

    // Generate public salt
    public_ = Rng.generate(config!.pubSize);

    // Build the input for KDF
    final h = Hash.init(config!.hash);
    h.update(Uint8List.fromList(pin.codeUnits));
    if (context != null) {
      h.update(context);
    }
    final pinHash = h.digest();

    // Derive the private key using Argon2id
    private_ = await Kdf.digest(config!.kdf, pinHash, public_!);
  }

  /// Unlock/verify PIN
  Future<void> unlock(String pin, [Uint8List? context]) async {
    if (public_ == null) {
      throw StateError('PIN not initialized');
    }

    // Build the input for KDF
    final h = Hash.init(config!.hash);
    h.update(Uint8List.fromList(pin.codeUnits));
    if (context != null) {
      h.update(context);
    }
    final pinHash = h.digest();

    // Derive and verify
    private_ = await Kdf.digest(config!.kdf, pinHash, public_!);
  }

  /// Lock the PIN (clear private key)
  void lock() {
    private_ = null;
  }

  /// Export to buffer
  Uint8List toBuffer() {
    final packet = proto.Pin(
      version: config!.version,
      public_2: public_!,
    );

    final message = proto.Message(
      type: proto.MessageType.PIN,
      pin: packet,
    );
    return message.writeToBuffer();
  }

  /// Import from buffer
  void fromBuffer(Uint8List buffer) {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.PIN || !message.hasPin()) {
      throw ArgumentError('Invalid message type');
    }

    final pin = message.pin;

    config = Config.pinVersions[pin.version];
    if (config == null) {
      throw ArgumentError('Unsupported pin version');
    }

    public_ = Uint8List.fromList(pin.public_2);
  }

  /// Convert to PinBlock for encryption
  PinBlock toPinBlock() {
    return PinBlock(this);
  }
}

/// PIN-based block encryption
class PinBlock {
  final Pin pin;

  PinBlock(this.pin);

  /// Encrypt data using PIN
  Future<Uint8List> encrypt(Uint8List plaintext, [int? version]) async {
    if (pin.private_ == null) {
      throw StateError('PIN is locked');
    }

    final config = Config.blockVersions[version ?? Config.blockDefaultVersion]!;
    
    final iv = Rng.generate(config.ivSize);
    final auth = Rng.generate(config.ivSize);

    // Hash the private key for encryption
    final h = Hash.init(config.hash);
    h.update(pin.private_!);
    final key = h.digest();

    final result = Cipher.encryptOneShot(config.algo, key, iv, plaintext, auth);

    // Pack into a simple format: version(1) + iv(16) + auth(16) + tag(16) + cipher
    final output = Uint8List(1 + 16 + 16 + 16 + result.ciphertext.length);
    output[0] = config.version;
    output.setRange(1, 17, iv);
    output.setRange(17, 33, auth);
    output.setRange(33, 49, result.tag);
    output.setRange(49, output.length, result.ciphertext);

    return output;
  }

  /// Decrypt data using PIN
  Future<Uint8List> decrypt(Uint8List ciphertext) async {
    if (pin.private_ == null) {
      throw StateError('PIN is locked');
    }

    // Unpack
    final version = ciphertext[0];
    final config = Config.blockVersions[version];
    if (config == null) {
      throw ArgumentError('Unsupported version');
    }

    final iv = ciphertext.sublist(1, 17);
    final auth = ciphertext.sublist(17, 33);
    final tag = ciphertext.sublist(33, 49);
    final cipher = ciphertext.sublist(49);

    // Hash the private key for decryption
    final h = Hash.init(config.hash);
    h.update(pin.private_!);
    final key = h.digest();

    return Cipher.decryptOneShot(
      config.algo,
      Uint8List.fromList(key),
      Uint8List.fromList(iv),
      Uint8List.fromList(cipher),
      Uint8List.fromList(tag),
      Uint8List.fromList(auth),
    );
  }
}
