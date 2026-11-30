import 'dart:convert';
import 'dart:typed_data';
import 'block.dart';
import 'config.dart';
import 'proto/packet.pb.dart' as proto;
import 'wrapper/hmac.dart';
import 'wrapper/kdf.dart';
import 'wrapper/rng.dart';

/// PIN-based authentication, as `pin.js` in the JS implementation
class Pin {
  /// Entity type identifier
  final String type = 'pin';

  /// PIN configuration
  PinVersion? config;

  /// Public portion (salt)
  Uint8List? public_;

  /// Private portion (derived key)
  Uint8List? private_;

  /// Optional wallet whose IRV is mixed into the derivation; anything with
  /// an `irv` (a user or machine wallet).
  final dynamic wallet;

  Pin([this.wallet]);

  /// Derive the private key from [pin], as `compute()` in `pin.js`:
  /// HMAC(irv, public) when bound to a wallet, then HMAC(that, public),
  /// then Argon2id over the UTF-8 PIN salted with it, and finally
  /// HMAC(that, context) when a context is given.
  Future<Uint8List> compute(String pin, [Uint8List? context]) async {
    if (public_ == null) {
      throw StateError('PIN not initialized');
    }

    var block = public_!;
    if (wallet != null) {
      final irv = wallet.irv as Uint8List?;
      if (irv == null) {
        throw StateError('Wallet is locked');
      }
      block = (Hmac.create(config!.hash, irv)..update(block)).digest();
    }

    block = (Hmac.create(config!.hash, block)..update(public_!)).digest();
    block = await Kdf.digest(config!.kdf, Uint8List.fromList(utf8.encode(pin)), block);

    if (context != null) {
      block = (Hmac.create(config!.hash, block)..update(context)).digest();
    }
    return block;
  }

  /// Generate PIN authentication
  Future<void> generate(String pin, [Uint8List? context, int? version]) async {
    config = Config.pinVersions[version ?? Config.pinDefaultVersion];
    public_ = Rng.generate(config!.pubSize);
    private_ = await compute(pin, context);
  }

  /// Unlock with [pin]. As in JS, a wrong PIN is not detected here: it
  /// gives another private key, and decryption with it fails.
  Future<void> unlock(String pin, [Uint8List? context]) async {
    private_ = await compute(pin, context);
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

  /// A [PinBlock] sharing this PIN's keys
  PinBlock toPinBlock() {
    return PinBlock(wallet)
      ..config = config
      ..public_ = public_
      ..private_ = private_;
  }
}

/// PIN-based block encryption, as `pinBlock` in `pin.js`: a [Block] with
/// the PIN as emitter (encrypt) or receiver (decrypt).
class PinBlock extends Pin {
  PinBlock([super.wallet]) {
    // PinBlock(pin) was the 1.0.0 API: the Pin would now be read as a
    // wallet and fail far from here.
    if (wallet is Pin) {
      throw ArgumentError.value(wallet, 'wallet', 'PinBlock takes a wallet; for a Pin use pin.toPinBlock()');
    }
  }

  /// Encrypt data using PIN
  Future<Uint8List> encrypt(Uint8List plaintext, [int? version]) {
    return (Block(version)..setEmitter(this)).encrypt(plaintext);
  }

  /// Decrypt data using PIN
  Future<Uint8List> decrypt(Uint8List ciphertext) {
    return (Block()..setReceiver(this)).decrypt(ciphertext);
  }
}
