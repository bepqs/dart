import 'dart:typed_data';
import '../config.dart';
import '../keys.dart';
import '../proto/packet.pb.dart' as proto;
import '../wrapper/hash.dart';
import '../wrapper/kdf.dart';
import '../wrapper/rng.dart';
import '../wrapper/cipher.dart';

/// User Wallet - Password-protected wallet with multiple keyslots
class UserWallet {
  /// Entity type identifier
  final String type = 'user';
  
  /// Wallet configuration
  UserWalletVersion? config;
  
  /// Public seed
  Uint8List? ps;
  
  /// Initial Random Vector (the master secret)
  Uint8List? irv;
  
  /// Wallet name
  String? name;
  
  /// Key manager
  late Keys keys;
  
  /// Password keyslots
  final List<_PasswordSlot> _keyslots = [];
  
  /// Locked keys data
  proto.WalletKeys? _lockedKeys;

  UserWallet() {
    keys = Keys(this);
  }

  /// Create a new user wallet
  Future<void> create([int? version]) async {
    if (version != null) {
      config = Config.userWalletVersions[version];
    }
    config ??= Config.userWalletVersions[Config.userWalletDefaultVersion];

    ps = Rng.generate(config!.psSize);
    irv = Rng.generate(config!.irvSize);
    _keyslots.clear();
  }

  /// Add a password to the wallet
  Future<Uint8List> addPassword(String password) async {
    if (irv == null) {
      throw StateError('Wallet not created or locked');
    }

    final slot = _PasswordSlot()
      ..id = Rng.generate(config!.idSize)
      ..iv = Rng.generate(config!.ivSize)
      ..auth = Rng.generate(config!.ivSize);

    // Build the hash for KDF
    final h = Hash.init(config!.hash);
    h.update(ps!);
    h.update(Uint8List.fromList(password.codeUnits));
    final passwordHash = h.digest();

    // Derive key using Argon2id
    final derivedKey = await Kdf.digest(config!.kdf, passwordHash, slot.id!);

    // Cipher the IRV
    final result = Cipher.encryptOneShot(
      config!.algo,
      derivedKey,
      slot.iv!,
      irv!,
      slot.auth!,
    );
    slot.cipher = result.ciphertext;
    slot.tag = result.tag;

    _keyslots.add(slot);

    return slot.id!;
  }

  /// Remove a password slot by ID
  void removePassword(Uint8List id) {
    final idHex = _bytesToHex(id);
    _keyslots.removeWhere((s) => _bytesToHex(s.id!) == idHex);
  }

  /// Search for a password in the wallet
  Future<Uint8List?> searchPassword(String password) async {
    for (final slot in _keyslots) {
      try {
        // Build the hash for KDF
        final h = Hash.init(config!.hash);
        h.update(ps!);
        h.update(Uint8List.fromList(password.codeUnits));
        final passwordHash = h.digest();

        // Derive key
        final derivedKey = await Kdf.digest(config!.kdf, passwordHash, slot.id!);

        // Try to decipher
        Cipher.decryptOneShot(
          config!.algo,
          derivedKey,
          slot.iv!,
          slot.cipher!,
          slot.tag!,
          slot.auth!,
        );

        return slot.id;
      } catch (_) {
        // Wrong password, try next slot
        continue;
      }
    }
    return null;
  }

  /// Lock the wallet
  Future<void> lock() async {
    // Save keys state
    final keysData = await keys.lockList();
    _lockedKeys = proto.WalletKeys()
      ..iv = Rng.generate(16)
      ..auth = Rng.generate(16)
      ..cipher = keysData
      ..tag = Uint8List(16);

    irv = null;
  }

  /// Unlock the wallet with password
  Future<void> unlock(String password) async {
    for (final slot in _keyslots) {
      try {
        // Build the hash for KDF
        final h = Hash.init(config!.hash);
        h.update(ps!);
        h.update(Uint8List.fromList(password.codeUnits));
        final passwordHash = h.digest();

        // Derive key
        final derivedKey = await Kdf.digest(config!.kdf, passwordHash, slot.id!);

        // Try to decipher
        irv = Cipher.decryptOneShot(
          config!.algo,
          derivedKey,
          slot.iv!,
          slot.cipher!,
          slot.tag!,
          slot.auth!,
        );

        // Unlock keys
        if (_lockedKeys != null) {
          await keys.unlockList(Uint8List.fromList(_lockedKeys!.cipher));
        }

        return;
      } catch (_) {
        // Wrong password, try next slot
        continue;
      }
    }

    throw StateError('Invalid password');
  }

  /// Export to buffer
  Future<Uint8List> toBuffer() async {
    final packet = proto.UserWallet()
      ..version = config!.version
      ..ps = ps!;
    
    if (name != null) {
      packet.name = name!;
    }

    for (final slot in _keyslots) {
      final ks = proto.UserWalletKey()
        ..id = slot.id!
        ..iv = slot.iv!
        ..auth = slot.auth!
        ..tag = slot.tag!
        ..cipher = slot.cipher!;
      packet.keyslot.add(ks);
    }

    if (_lockedKeys != null) {
      packet.keys = _lockedKeys!;
    }

    final message = proto.Message(
      type: proto.MessageType.USER_WALLET,
      userWallet: packet,
    );
    return message.writeToBuffer();
  }

  /// Import from buffer
  Future<void> fromBuffer(Uint8List buffer) async {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.USER_WALLET) {
      throw ArgumentError('Invalid message type');
    }

    if (!message.hasUserWallet()) {
      throw ArgumentError('No user wallet');
    }
    final wallet = message.userWallet;

    config = Config.userWalletVersions[wallet.version];
    if (config == null) {
      throw ArgumentError('Unsupported version');
    }

    ps = Uint8List.fromList(wallet.ps);
    name = wallet.hasName() ? wallet.name : null;

    _keyslots.clear();
    for (final ks in wallet.keyslot) {
      final slot = _PasswordSlot()
        ..id = Uint8List.fromList(ks.id)
        ..iv = Uint8List.fromList(ks.iv)
        ..auth = Uint8List.fromList(ks.auth)
        ..tag = Uint8List.fromList(ks.tag)
        ..cipher = Uint8List.fromList(ks.cipher);
      _keyslots.add(slot);
    }

    _lockedKeys = wallet.hasKeys() ? wallet.keys : null;
  }

  /// Get plaintext secret (sensitive!)
  Future<Uint8List> getSecret() async {
    if (irv == null) {
      throw StateError('User wallet locked');
    }

    final packet = proto.WalletKeySecret()
      ..version = config!.version
      ..type = 'user'
      ..pubSeed = ps!
      ..irv = irv!;

    final message = proto.Message(
      type: proto.MessageType.KEY_SECRET,
      walletKeySecret: packet,
    );
    return message.writeToBuffer();
  }

  /// Set wallet from plaintext secret
  Future<void> setSecret(Uint8List buffer) async {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.KEY_SECRET) {
      throw ArgumentError('Invalid message type');
    }

    if (!message.hasWalletKeySecret()) {
      throw ArgumentError('No secret key');
    }
    final packet = message.walletKeySecret;

    if (packet.type != 'user') {
      throw ArgumentError('Not a user wallet secret');
    }

    config = Config.userWalletVersions[packet.version];
    if (config == null) {
      throw ArgumentError('Unsupported version');
    }

    ps = Uint8List.fromList(packet.pubSeed);
    irv = Uint8List.fromList(packet.irv);

    // Unlock keys if we have locked keys data
    if (_lockedKeys != null) {
      await keys.unlockList(Uint8List.fromList(_lockedKeys!.cipher));
    }
  }

  /// Get human-readable explanation
  List<String> explain([bool recur = true]) {
    final lines = <String>[];

    lines.add('bepqs User Wallet:');

    if (config == null) {
      lines.add('Not configured');
      return lines;
    }

    lines.add('Version: ${config!.explain()}');
    lines.add('');
    if (name != null) {
      lines.add('Name: $name');
    }
    lines.add('Current IRV state: ${irv != null ? "UNLOCKED" : "LOCKED"}');
    lines.add('Public seed: ${_bytesToHex(ps!)}');
    lines.add('Password slots: ${_keyslots.length}');

    if (recur) {
      final keyLines = keys.explain();
      if (keyLines.isNotEmpty) {
        lines.add('');
        lines.addAll(keyLines);
      }
    }

    return lines;
  }

  String _bytesToHex(Uint8List bytes) {
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }
}

/// Internal password slot
class _PasswordSlot {
  Uint8List? id;
  Uint8List? iv;
  Uint8List? auth;
  Uint8List? tag;
  Uint8List? cipher;
}
