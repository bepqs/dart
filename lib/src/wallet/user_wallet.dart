import 'dart:convert';
import 'dart:typed_data';
import '../config.dart';
import '../keys.dart';
import '../proto/packet.pb.dart' as proto;
import '../wrapper/hmac.dart';
import '../wrapper/kdf.dart';
import '../wrapper/rng.dart';
import '../wrapper/cipher.dart';

/// User Wallet - Password-protected wallet with multiple keyslots
///
/// Each [addPassword], [searchPassword] and [unlock] (and their bytes
/// variants) runs Argon2id once: synchronous and 128 MiB, so an app should
/// run it off its UI isolate. `Isolate.run` copies the wallet it captures:
/// return the wallet (or what you need from it, such as [toBuffer]) from the
/// closure and use that, since the wallet you passed in does not change.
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

  /// The most password slots a wallet holds, as in `userWallet.js`.
  static const maxPasswords = 65535;

  /// Add a password to the wallet; returns the id of its slot.
  ///
  /// As `addPassword()` in `userWallet.js`: the slot secret is Argon2id over
  /// the UTF-8 password salted with the public seed, the slot id is an HMAC
  /// of the public seed keyed with that secret, and the secret encrypts the
  /// IRV. A password therefore finds its slot in one KDF pass. A password
  /// that is already in the wallet gets the same id, and its new slot
  /// replaces the old one in place, as the JS keyslot map does.
  Future<Uint8List> addPassword(String password) => addPasswordBytes(_utf8(password));

  /// [addPassword] with raw bytes, as `addPassword(buffer)` in JS: a passkey
  /// PRF output opens the wallet this way. The web passes the 32-byte PRF
  /// output; like `userWallet.js`, this takes any non-empty bytes, so checking
  /// the length is up to the caller.
  Future<Uint8List> addPasswordBytes(Uint8List password) async {
    if (irv == null) {
      throw StateError('Wallet not created or locked');
    }

    final secret = await _passwordSecret(password);
    final slot = _PasswordSlot()
      ..id = _slotId(secret)
      ..iv = Rng.generate(config!.ivSize)
      ..auth = Rng.generate(config!.ivSize);

    final existing = _indexOf(slot.id!);
    if (existing == -1 && _keyslots.length >= maxPasswords) {
      throw StateError('Too many passwords in the wallet');
    }

    // Cipher the IRV under the slot secret
    final result = Cipher.encryptOneShot(
      config!.algo,
      secret,
      slot.iv!,
      irv!,
      slot.auth!,
    );
    slot.cipher = result.ciphertext;
    slot.tag = result.tag;

    if (existing == -1) {
      _keyslots.add(slot);
    } else {
      _keyslots[existing] = slot;
    }

    return slot.id!;
  }

  /// `PoS()` in `userWallet.js`: the KDF over the password, salted with the
  /// public seed.
  Future<Uint8List> _passwordSecret(Uint8List password) {
    return Kdf.digest(config!.kdf, password, ps!);
  }

  static Uint8List _utf8(String text) => Uint8List.fromList(utf8.encode(text));

  /// HMAC of the public seed keyed with the slot secret, cut to `idSize`.
  Uint8List _slotId(Uint8List secret) {
    final hmac = Hmac.create(config!.hash, secret)..update(ps!);
    return Uint8List.fromList(hmac.digest().sublist(0, config!.idSize));
  }

  int _indexOf(Uint8List id) {
    final idHex = _bytesToHex(id);
    return _keyslots.indexWhere((slot) => _bytesToHex(slot.id!) == idHex);
  }

  /// How many password slots the wallet has (passwords and passkey PRFs).
  int get passwordCount => _keyslots.length;

  /// Remove a password slot by ID
  void removePassword(Uint8List id) {
    final idHex = _bytesToHex(id);
    _keyslots.removeWhere((s) => _bytesToHex(s.id!) == idHex);
  }

  /// Search for a password in the wallet; returns the id of its slot, or null.
  Future<Uint8List?> searchPassword(String password) => searchPasswordBytes(_utf8(password));

  /// [searchPassword] with raw bytes.
  Future<Uint8List?> searchPasswordBytes(Uint8List password) async {
    final index = _indexOf(_slotId(await _passwordSecret(password)));
    return index == -1 ? null : _keyslots[index].id;
  }

  /// Store the current key list in the wallet, as `save()` in
  /// `userWallet.js`. Call it before [toBuffer] when keys changed.
  Future<void> save() async {
    _lockedKeys = await keys.toWalletKeys();
  }

  /// Lock the wallet
  Future<void> lock() async {
    _lockedKeys = await keys.lockList();
    irv = null;
  }

  /// Unlock the wallet with [password] and derive every key its list names.
  ///
  /// Throws a [StateError] when the password opens no slot (`userWallet.js`
  /// throws "Key not found"), and an [ArgumentError] for an empty password,
  /// which Argon2id refuses (hash-wasm too).
  Future<void> unlock(String password) => unlockBytes(_utf8(password));

  /// [unlock] with raw bytes, such as a passkey PRF output. Throws a
  /// [StateError] when they open no slot, and an [ArgumentError] when empty.
  Future<void> unlockBytes(Uint8List password) async {
    final secret = await _passwordSecret(password);
    final index = _indexOf(_slotId(secret));
    if (index == -1) {
      throw StateError('Invalid password');
    }
    final slot = _keyslots[index];

    irv = Cipher.decryptOneShot(
      config!.algo,
      secret,
      slot.iv!,
      slot.cipher!,
      slot.tag!,
      slot.auth!,
    );

    // Unlock keys
    await keys.unlockList(_lockedKeys);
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
      // As the JS keyslot map keyed by id: a repeated id keeps the first
      // position and the last slot.
      final existing = _indexOf(slot.id!);
      if (existing == -1) {
        _keyslots.add(slot);
      } else {
        _keyslots[existing] = slot;
      }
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
      await keys.unlockList(_lockedKeys);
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
