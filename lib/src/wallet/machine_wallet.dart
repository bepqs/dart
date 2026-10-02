import 'dart:typed_data';
import '../config.dart';
import '../keys.dart';
import '../proto/packet.pb.dart' as proto;
import '../wrapper/hmac.dart';
import '../wrapper/rng.dart';
import '../wrapper/cipher.dart';

/// Machine Wallet - Secret-based wallet for automated systems
class MachineWallet {
  /// Entity type identifier
  final String type = 'machine';
  
  /// Wallet configuration
  MachineWalletVersion? config;
  
  /// Public seed
  Uint8List? ps;
  
  /// Initial vector
  Uint8List? iv;
  
  /// Authentication data
  Uint8List? auth;
  
  /// Auth tag
  Uint8List? tag;
  
  /// Encrypted IRV
  Uint8List? cipher;
  
  /// Initial Random Vector (the master secret)
  Uint8List? irv;
  
  /// Wallet name
  String? name;
  
  /// Key manager
  late Keys keys;
  
  /// Locked keys data
  proto.WalletKeys? _lockedKeys;

  MachineWallet() {
    keys = Keys(this);
  }

  /// Create a new machine wallet
  Future<void> create([int? version]) async {
    if (version != null) {
      config = Config.machineWalletVersions[version];
    }
    config ??= Config.machineWalletVersions[Config.machineWalletDefaultVersion];

    ps = Rng.generate(config!.psSize);
    iv = Rng.generate(config!.ivSize);
    auth = Rng.generate(config!.ivSize);
    irv = Rng.generate(config!.cipherSize);
  }

  /// Save wallet state
  Future<Uint8List> save([Uint8List? secret, bool lockIt = false]) async {
    // Lock derivated keys
    if (lockIt) {
      final locked = await keys.lockList();
      _lockedKeys = proto.WalletKeys()
        ..iv = Rng.generate(16)
        ..auth = Rng.generate(16)
        ..cipher = locked
        ..tag = Uint8List(16);
    } else {
      final keysData = await keys.toWalletKeys();
      _lockedKeys = proto.WalletKeys()
        ..iv = Rng.generate(16)
        ..auth = Rng.generate(16)
        ..cipher = keysData
        ..tag = Uint8List(16);
    }

    // Lock IRV
    secret ??= Rng.generate(config!.keySize);

    // Construct secret
    final hmac = Hmac.create(config!.hash, secret);
    hmac.update(ps!);
    final secretDigested = hmac.digest();

    // Cipher the key
    final result = Cipher.encryptOneShot(
      config!.algo,
      secretDigested,
      iv!,
      irv!,
      auth!,
    );
    cipher = result.ciphertext;
    tag = result.tag;

    return secret;
  }

  /// Lock the wallet
  Future<Uint8List> lock([Uint8List? secret]) async {
    final ret = await save(secret, true);
    irv = null;
    return ret;
  }

  /// Unlock the wallet
  Future<void> unlock(Uint8List secret) async {
    // Construct secret
    final hmac = Hmac.create(config!.hash, secret);
    hmac.update(ps!);
    final secretDigested = hmac.digest();

    // Unlock the IRV
    irv = Cipher.decryptOneShot(
      config!.algo,
      secretDigested,
      iv!,
      cipher!,
      tag!,
      auth!,
    );

    // Unlock keys
    if (_lockedKeys != null) {
      await keys.unlockList(Uint8List.fromList(_lockedKeys!.cipher));
    }
  }

  /// Export to buffer
  Future<Uint8List> toBuffer() async {
    final packet = proto.MachineWallet(
      version: config!.version,
      ps: ps,
      iv: iv,
      auth: auth,
      tag: tag,
      cipher: cipher,
      name: name,
      keys: _lockedKeys,
    );

    final message = proto.Message(
      type: proto.MessageType.MACHINE_WALLET,
      machineWallet: packet,
    );
    return message.writeToBuffer();
  }

  /// Import from buffer
  Future<void> fromBuffer(Uint8List buffer) async {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.MACHINE_WALLET || !message.hasMachineWallet()) {
      throw ArgumentError('Invalid message type');
    }

    final wallet = message.machineWallet;

    config = Config.machineWalletVersions[wallet.version];
    if (config == null) {
      throw ArgumentError('Unsupported version');
    }

    ps = Uint8List.fromList(wallet.ps);
    iv = Uint8List.fromList(wallet.iv);
    auth = Uint8List.fromList(wallet.auth);
    tag = Uint8List.fromList(wallet.tag);
    cipher = Uint8List.fromList(wallet.cipher);
    name = wallet.name;
    _lockedKeys = wallet.keys;
  }

  /// Get plaintext secret (sensitive!)
  Future<Uint8List> getSecret() async {
    if (irv == null) {
      throw StateError('Machine wallet locked');
    }

    final packet = proto.WalletKeySecret(
      version: config!.version,
      type: 'machine',
      pubSeed: ps,
      irv: irv,
    );

    final message = proto.Message(
      type: proto.MessageType.KEY_SECRET,
      walletKeySecret: packet,
    );
    return message.writeToBuffer();
  }

  /// Set wallet from plaintext secret
  Future<void> setSecret(Uint8List buffer) async {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.KEY_SECRET || !message.hasWalletKeySecret()) {
      throw ArgumentError('Invalid message type');
    }

    final packet = message.walletKeySecret;

    if (packet.type != 'machine') {
      throw ArgumentError('Not a machine wallet secret');
    }

    config = Config.machineWalletVersions[packet.version];
    if (config == null) {
      throw ArgumentError('Unsupported version');
    }

    ps = Uint8List.fromList(packet.pubSeed);
    iv = Rng.generate(config!.ivSize);
    auth = Rng.generate(config!.ivSize);
    irv = Uint8List.fromList(packet.irv);

    // Unlock keys if we have locked keys data
    if (_lockedKeys != null) {
      await keys.unlockList(Uint8List.fromList(_lockedKeys!.cipher));
    }
  }

  /// Get human-readable explanation
  List<String> explain([bool recur = true]) {
    final lines = <String>[];

    lines.add('bepqs Machine Wallet:');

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

    if (iv != null && auth != null && tag != null && cipher != null) {
      lines.add('');
      lines.add('Master key information:');
      lines.add('  Initial vector: ${_bytesToBase64(iv!)}');
      lines.add('  AE Auth: ${_bytesToBase64(auth!)}');
      lines.add('  AE Tag: ${_bytesToBase64(tag!)}');
      lines.add('  Cipher: ${_bytesToBase64(cipher!)}');
    }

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

  String _bytesToBase64(Uint8List bytes) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    final result = StringBuffer();
    for (var i = 0; i < bytes.length; i += 3) {
      final b1 = bytes[i];
      final b2 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      final b3 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      result.write(chars[(b1 >> 2) & 0x3f]);
      result.write(chars[((b1 << 4) | (b2 >> 4)) & 0x3f]);
      result.write(i + 1 < bytes.length ? chars[((b2 << 2) | (b3 >> 6)) & 0x3f] : '=');
      result.write(i + 2 < bytes.length ? chars[b3 & 0x3f] : '=');
    }
    return result.toString();
  }
}
