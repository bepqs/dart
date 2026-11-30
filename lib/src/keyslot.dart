import 'dart:convert';
import 'dart:typed_data';
import 'config.dart';
import 'hybrid_key.dart';
import 'keys.dart';
import 'proto/packet.pb.dart' as proto;
import 'wrapper/hash.dart';
import 'wrapper/hmac.dart';
import 'wrapper/rng.dart';
import 'wrapper/cipher.dart';

/// Keyslot - Access control mechanism for sharing secrets
class Keyslot {
  /// Entity type identifier
  final String type = 'keyslot';
  
  /// Keyslot configuration
  KeyslotVersion? config;
  
  /// Keyslot identifier
  Uint8List? id;
  
  /// Keyslot secret (when unlocked)
  Uint8List? secret;
  
  /// IRV for key derivation
  Uint8List? irv;
  
  /// List of slots (keyed by hex ID)
  final Map<String, _SlotEntry> list = {};
  
  /// Shadow keys for keyslot-to-keyslot authorization
  Keys? shadow;

  /// Options
  final bool withPublic;

  Keyslot({this.withPublic = false});

  /// Generate shadow keys
  Future<void> _generateShadow(List<int>? keys) async {
    if (keys == null || keys.isEmpty) return;
    
    shadow = Keys(this);
    for (final version in keys) {
      await shadow!.unlock('shadow', version);
    }
  }

  /// Generate a new keyslot
  Future<void> generate([int? version, List<int>? shadowKeys]) async {
    if (version != null) {
      config = Config.keyslotVersions[version];
    }
    config ??= Config.keyslotVersions[Config.keyslotDefaultVersion];

    id = Rng.generate(16);
    secret = Rng.generate(config!.secretSize);
    list.clear();

    irv = secret;

    await _generateShadow(shadowKeys);
  }

  /// Find keys that have access to this keyslot
  List<HybridKey> findAccess(Keys keys, {bool doBreak = false}) {
    final ret = <HybridKey>[];

    for (final key in keys.list.values) {
      final sKey = _bytesToHex(key.id!);
      if (list.containsKey(sKey)) {
        ret.add(key);
        if (doBreak) break;
      }
    }

    return ret;
  }

  /// Derive a symmetric key from the keyslot secret: an HMAC over the UTF-8
  /// bytes of [name], as `getKey()` in `keyslot.js`.
  Future<Uint8List> getKey(String name) async {
    if (secret == null) {
      throw StateError('Keyslot is locked');
    }

    final hmac = Hmac.create(config!.hash, secret!);
    hmac.update(Uint8List.fromList(utf8.encode(name)));
    return hmac.digest();
  }

  /// Unlock the keyslot with an authorized key
  Future<void> unlock(dynamic hk) async {
    final sKey = _bytesToHex(hk.id as Uint8List);
    if (!list.containsKey(sKey)) {
      throw StateError('Key #$sKey is not allowed');
    }

    final slot = list[sKey]!;

    if (hk.type == 'key') {
      // Unlock with HybridKey
      final key = hk as HybridKey;
      
      HybridKey source = key;
      if (slot.ephemeral != null && slot.ephemeral!.isNotEmpty) {
        final ephemeral = HybridKey();
        await ephemeral.fromBuffer(slot.ephemeral!);
        source = ephemeral;
      }

      // Decapsulate the capsule
      final secretBytes = await key.decap(source, slot.capsule!);

      // Rehash the secret
      final sh = Hash.init(config!.hash);
      sh.update(secretBytes);
      final finalSecret = sh.digest();

      // Decipher the keyslot secret
      secret = Cipher.decryptOneShot(
        config!.algo,
        finalSecret,
        slot.iv!,
        slot.cipher!,
        slot.tag!,
        slot.auth!,
      );
    } else if (hk.type == 'keyslot') {
      // Unlock with another Keyslot
      final ks = hk as Keyslot;
      
      if (slot.ephemeral != null && slot.ephemeral!.isNotEmpty) {
        final ephemeral = HybridKey();
        await ephemeral.fromBuffer(slot.ephemeral!);

        final best = ks.shadow?.agreement(ephemeral);
        if (best == null) {
          throw StateError('No compatible shadow key');
        }

        final secretBytes = await best.tx.decap(best.rx, slot.capsule!);

        final sh = Hash.init(config!.hash);
        sh.update(secretBytes);
        final finalSecret = sh.digest();

        secret = Cipher.decryptOneShot(
          config!.algo,
          finalSecret,
          slot.iv!,
          slot.cipher!,
          slot.tag!,
          slot.auth!,
        );
      } else {
        if (ks.secret == null) {
          throw StateError('Provided keyslot is locked');
        }

        final sh = Hash.init(config!.hash);
        sh.update(ks.secret!);
        final finalSecret = sh.digest();

        secret = Cipher.decryptOneShot(
          config!.algo,
          finalSecret,
          slot.iv!,
          slot.cipher!,
          slot.tag!,
          slot.auth!,
        );
      }
    }

    irv = secret;
  }

  /// Lock the keyslot
  void lock() {
    secret = null;
  }

  /// Allow a key to access this keyslot
  Future<void> allow(dynamic hk) async {
    if (secret == null) {
      throw StateError('Keyslot is locked');
    }

    final sKey = _bytesToHex(hk.id as Uint8List);
    if (list.containsKey(sKey)) {
      throw StateError('Key #$sKey already exists');
    }

    if (hk.type == 'key') {
      final key = hk as HybridKey;
      
      final slot = _SlotEntry()
        ..type = 1
        ..id = key.id!
        ..iv = Rng.generate(config!.ivSize)
        ..auth = Rng.generate(config!.ivSize);

      // Create ephemeral if we only have public key
      HybridKey emitter = key;
      if (key.rand == null) {
        final ephemeral = HybridKey();
        await ephemeral.unlock(
          'ephemeral',
          Rng.generate(config!.secretSize),
          key.config!.version,
        );
        emitter = ephemeral;
        slot.ephemeral = await ephemeral.toBuffer();
      }

      // Create capsule
      final capsule = await emitter.encap(key, 0, !withPublic);
      slot.capsule = capsule.capsule;

      // Rehash and cipher the secret
      final sh = Hash.init(config!.hash);
      sh.update(capsule.secret);
      final finalSecret = sh.digest();

      final result = Cipher.encryptOneShot(
        config!.algo,
        finalSecret,
        slot.iv!,
        secret!,
        slot.auth!,
      );
      slot.cipher = result.ciphertext;
      slot.tag = result.tag;

      list[sKey] = slot;
    } else if (hk.type == 'keyslot') {
      final ks = hk as Keyslot;
      
      final slot = _SlotEntry()
        ..type = 2
        ..id = ks.id!
        ..iv = Rng.generate(config!.ivSize)
        ..auth = Rng.generate(config!.ivSize);

      if (ks.secret != null) {
        // Use symmetric key
        final sh = Hash.init(config!.hash);
        sh.update(ks.secret!);
        final finalSecret = sh.digest();

        final result = Cipher.encryptOneShot(
          config!.algo,
          finalSecret,
          slot.iv!,
          secret!,
          slot.auth!,
        );
        slot.cipher = result.ciphertext;
        slot.tag = result.tag;
      } else if (ks.shadow != null) {
        // Use shadow key
        final best = ks.shadow!.best();
        if (best == null) {
          throw StateError('Shadow key not available');
        }

        final ephemeral = HybridKey();
        await ephemeral.unlock(
          'ephemeral',
          Rng.generate(config!.secretSize),
          best.config!.version,
        );
        slot.ephemeral = await ephemeral.toBuffer();

        final capsule = await ephemeral.encap(best, 0, !withPublic);
        slot.capsule = capsule.capsule;

        final sh = Hash.init(config!.hash);
        sh.update(capsule.secret);
        final finalSecret = sh.digest();

        final result = Cipher.encryptOneShot(
          config!.algo,
          finalSecret,
          slot.iv!,
          secret!,
          slot.auth!,
        );
        slot.cipher = result.ciphertext;
        slot.tag = result.tag;
      }

      list[sKey] = slot;
    }
  }

  /// Revoke a key's access
  void revoke(dynamic hk) {
    final sKey = _bytesToHex(hk.id as Uint8List);
    if (!list.containsKey(sKey)) {
      throw StateError('Key #$sKey is not allowed');
    }
    list.remove(sKey);
  }

  /// Export to buffer
  Future<Uint8List> toBuffer() async {
    final keyslot = proto.Keyslot(
      version: config!.version,
      id: id!,
    );

    for (final entry in list.values) {
      final slot = proto.Slot()
        ..type = entry.type
        ..id = entry.id!
        ..iv = entry.iv!
        ..auth = entry.auth!
        ..tag = entry.tag!
        ..cipher = entry.cipher!
        ..capsule = entry.capsule ?? Uint8List(0)
        ..ephemeral = entry.ephemeral ?? Uint8List(0);
      keyslot.slots.add(slot);
    }

    if (shadow != null) {
      for (final key in shadow!.list.values) {
        keyslot.shadows.add(await key.pack());
      }
    }

    final message = proto.Message(
      type: proto.MessageType.KEYSLOT,
      keyslot: keyslot,
    );
    return message.writeToBuffer();
  }

  /// Import from buffer
  Future<void> fromBuffer(Uint8List buffer) async {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.KEYSLOT || !message.hasKeyslot()) {
      throw ArgumentError('Invalid message type');
    }

    final keyslot = message.keyslot;

    config = Config.keyslotVersions[keyslot.version];
    if (config == null) {
      throw ArgumentError('Unsupported keyslot version');
    }

    id = Uint8List.fromList(keyslot.id);
    list.clear();

    for (final slot in keyslot.slots) {
      final entry = _SlotEntry()
        ..type = slot.type
        ..id = Uint8List.fromList(slot.id)
        ..iv = Uint8List.fromList(slot.iv)
        ..auth = Uint8List.fromList(slot.auth)
        ..tag = Uint8List.fromList(slot.tag)
        ..cipher = Uint8List.fromList(slot.cipher)
        ..capsule = Uint8List.fromList(slot.capsule)
        ..ephemeral = Uint8List.fromList(slot.ephemeral);
      
      final sKey = _bytesToHex(entry.id!);
      list[sKey] = entry;
    }

    if (keyslot.shadows.isNotEmpty) {
      shadow = Keys(this);
      for (final shadowKey in keyslot.shadows) {
        final key = HybridKey();
        await key.unpack(shadowKey);
        final rname = 'hyperproofK${key.config!.version}://shadow:0';
        key.keyName = rname;
        shadow!.list[rname] = key;
      }
    }
  }

  String _bytesToHex(Uint8List bytes) {
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }
}

/// Internal slot entry
class _SlotEntry {
  int type = 0;
  Uint8List? id;
  Uint8List? iv;
  Uint8List? auth;
  Uint8List? tag;
  Uint8List? capsule;
  Uint8List? cipher;
  Uint8List? ephemeral;
}
