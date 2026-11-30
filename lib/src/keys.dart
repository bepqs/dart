import 'dart:convert';
import 'dart:typed_data';
import 'config.dart';
import 'hybrid_key.dart';
import 'proto/packet.pb.dart' as proto;
import 'wrapper/cipher.dart';
import 'wrapper/hash.dart';
import 'wrapper/rng.dart';

/// Separates the serialized keys in the locked list, as in `keys.js`.
final _separator = Uint8List.fromList(utf8.encode('HP\n\n'));

/// One key of a wallet's list: what is stored, not the key itself.
class WalletKeyEntry {
  const WalletKeyEntry({required this.name, required this.version, this.revoked = false});

  /// `hyperproofK<version>://<name>:<position>`
  final String name;
  final int version;
  final bool revoked;
}

/// Keys manager for wallets, as `keys.js` in the JS implementation.
/// Every key is derived from the wallet's IRV and its full name
/// `hyperproofK<version>://<name>:<position>`; the wallet stores only the
/// list of names, encrypted under a hash of the IRV.
class Keys {
  /// Reference to parent wallet (provides IRV and config)
  final dynamic wallet;

  /// Map of full key name to HybridKey
  final Map<String, HybridKey> list = {};

  /// Listed keys this library cannot derive yet (an algorithm it lacks),
  /// kept so that saving the wallet does not drop them.
  final Map<String, WalletKeyEntry> unavailable = {};

  Keys(this.wallet);

  /// The full name of a key, as `keys.js` names it:
  /// `hyperproofK<version>://<name>:<position>`.
  static String fullName(String name, int version, [int position = 0]) =>
      'hyperproofK$version://$name:$position';

  Uint8List get _irv {
    final irv = wallet.irv as Uint8List?;
    if (irv == null || irv.isEmpty) {
      throw StateError('Wallet is locked');
    }
    return irv;
  }

  /// Unlock/derive a key by name and version, from its full name
  /// ([fullName]), as `unlock()` in `keys.js`.
  Future<HybridKey> unlock(String name, [int? version, int position = 0]) async {
    version ??= Config.keysWalletDefaultVersion;
    if (Config.keysWalletVersions[version] == null) {
      // keys.js dies here too (`config.version` of undefined); without this,
      // HybridKey.unlock falls back to the default version under this name.
      throw ArgumentError.value(version, 'version', 'Unknown key version');
    }
    final rname = fullName(name, version, position);

    final existing = list[rname];
    if (existing != null) {
      return existing;
    }

    final key = HybridKey();
    await key.unlock(rname, _irv, version);
    key.keyName = rname;
    list[rname] = key;
    return key;
  }

  /// Get an existing key by name and version
  HybridKey? get(String name, [int? version, int position = 0]) {
    return list[fullName(name, version ?? Config.keysWalletDefaultVersion, position)];
  }

  /// Remove a key by name and version
  bool remove(String name, [int? version, int position = 0]) {
    final rname = fullName(name, version ?? Config.keysWalletDefaultVersion, position);
    unavailable.remove(rname);
    final key = list.remove(rname);
    key?.lock();
    return key != null;
  }

  /// Lock every key
  void lock() {
    for (final key in list.values) {
      key.lock();
    }
  }

  /// Get the key with highest priority
  HybridKey? best() {
    HybridKey? bestKey;
    var bestPriority = -1;
    for (final key in list.values) {
      final config = key.config;
      if (config == null || config.deprecated || key.revoked) continue;
      if (config.priority > bestPriority) {
        bestPriority = config.priority;
        bestKey = key;
      }
    }
    return bestKey;
  }

  /// Find a compatible key pair for agreement
  ({HybridKey tx, HybridKey rx})? agreement(HybridKey receiver) {
    for (final key in list.values) {
      if (!key.revoked && key.config?.version == receiver.config?.version) {
        return (tx: key, rx: receiver);
      }
    }
    return null;
  }

  /// Derive the "world" keys (versions marked world and not deprecated) in
  /// [group], skipping positions that are revoked. A version whose algorithm
  /// this library lacks is listed in [unavailable] so it is still saved.
  Future<List<int>> generateWorldKeys([String group = '_wk']) async {
    final created = <int>[];
    for (final config in Config.keysWalletVersions.values) {
      if (config.deprecated || !config.world) continue;
      var position = 0;
      try {
        HybridKey key;
        do {
          key = await unlock(group, config.version, position);
          position++;
        } while (key.revoked);
      } on UnsupportedError {
        final rname = fullName(group, config.version, position);
        unavailable[rname] = WalletKeyEntry(name: rname, version: config.version);
      }
      created.add(config.version);
    }
    return created;
  }

  /// The domain of a full key name: `hyperproofK22://fab.kipmi:0` → `fab.kipmi`,
  /// as `parseProto()` in `keys.js`.
  static String groupOf(String fullName) {
    final rest = fullName.substring(fullName.indexOf('://') + 3);
    return rest.split(':').first;
  }

  /// The public keys to publish, as `getPublic()` in `keys.js`: every key
  /// that is not revoked, highest priority first, only [group]'s when given,
  /// in a KEY_PUBLIC message. Keys this library cannot derive are left out.
  ///
  /// At sign-up and restore, Kipmi ID's web makes the world keys in `_wk`
  /// (the webdriver's createUser) and in its FAB group (`kernel.config.fab.id`),
  /// locks and unlocks the wallet, then sends `getPublic(fab.id)`. keys.js does
  /// not set `keyName` on keys that `unlockList` derived, so its group filter
  /// lets every key through and the web publishes both groups. This library
  /// names those keys, so the filter applies: call `getPublic()` with no group
  /// to send what the web sends.
  Future<Uint8List> getPublic([String? group]) async {
    // Highest priority first; equal priorities keep the list order, as the
    // stable sort in JS does.
    final keys = list.values.toList();
    final ordered = [for (var i = 0; i < keys.length; i++) (i, keys[i])]
      ..sort((a, b) {
        final byPriority = (b.$2.config?.priority ?? 0).compareTo(a.$2.config?.priority ?? 0);
        return byPriority != 0 ? byPriority : a.$1.compareTo(b.$1);
      });
    final packet = proto.WalletKeyPublic();
    for (final (_, key) in ordered) {
      if (key.revoked) continue;
      if (group != null && key.keyName != null && groupOf(key.keyName!) != group) continue;
      packet.keys.add(await key.pack());
    }
    return proto.Message(type: proto.MessageType.KEY_PUBLIC, walletKeyPublic: packet).writeToBuffer();
  }

  /// Everything the list holds, derived or not.
  List<WalletKeyEntry> get entries => [
    for (final entry in list.entries)
      WalletKeyEntry(name: entry.key, version: entry.value.config!.version, revoked: entry.value.revoked),
    for (final entry in unavailable.entries)
      if (!list.containsKey(entry.key)) entry.value,
  ];

  /// The encrypted list of key names to store in the wallet, as
  /// `toWalletKeys()` in `keys.js`.
  Future<proto.WalletKeys> toWalletKeys() async {
    final irv = _irv;
    final config = wallet.config;
    final packet = proto.WalletKeys(
      iv: Rng.generate(config.ivSize as int),
      auth: Rng.generate(config.ivSize as int),
    );

    final items = entries;
    if (items.isEmpty) {
      return packet;
    }

    final plain = BytesBuilder(copy: false);
    for (final entry in items) {
      // revoked only when true: keys.js leaves the field out otherwise.
      plain.add(
        proto.WalletKey(version: entry.version, name: entry.name, revoked: entry.revoked ? true : null).writeToBuffer(),
      );
      plain.add(_separator);
    }

    final result = Cipher.encryptOneShot(
      config.algo as String,
      Hash.digest(config.hash as String, irv),
      Uint8List.fromList(packet.iv),
      plain.takeBytes(),
      Uint8List.fromList(packet.auth),
    );
    packet
      ..tag = result.tag
      ..cipher = result.ciphertext;
    return packet;
  }

  /// The entries of a key list in the format the JS library writes, as
  /// `fromWalletKeys()` in `keys.js`: `WalletKey` messages separated by
  /// `HP\n\n`, encrypted with the wallet's cipher under a hash of its IRV.
  /// Only the names are read; no key is derived. An absent or empty list
  /// reads as no entries. Throws [StateError] when the wallet is locked.
  Future<List<WalletKeyEntry>> fromWalletKeys(proto.WalletKeys? locked) async {
    final irv = _irv;
    if (locked == null || locked.cipher.isEmpty) {
      return const [];
    }

    final config = wallet.config;
    final plain = Cipher.decryptOneShot(
      config.algo as String,
      Hash.digest(config.hash as String, irv),
      Uint8List.fromList(locked.iv),
      Uint8List.fromList(locked.cipher),
      Uint8List.fromList(locked.tag),
      Uint8List.fromList(locked.auth),
    );

    final result = <WalletKeyEntry>[];
    for (final part in _split(plain)) {
      final key = proto.WalletKey.fromBuffer(part);
      if (key.version > 0) {
        result.add(WalletKeyEntry(name: key.name, version: key.version, revoked: key.revoked));
      }
    }
    return result;
  }

  /// Lock every key and return the list to store, as `lockList()` in `keys.js`.
  Future<proto.WalletKeys> lockList() async {
    lock();
    final locked = await toWalletKeys();
    list.clear();
    unavailable.clear();
    return locked;
  }

  /// Derive every key in [locked] again, as `unlockList()` in `keys.js`.
  Future<void> unlockList(proto.WalletKeys? locked) async {
    final items = await fromWalletKeys(locked);
    list.clear();
    unavailable.clear();
    for (final entry in items) {
      try {
        final key = HybridKey();
        await key.unlock(entry.name, _irv, entry.version);
        key
          ..keyName = entry.name
          ..revoked = entry.revoked;
        list[entry.name] = key;
      } on UnsupportedError {
        unavailable[entry.name] = entry;
      }
    }
  }

  static List<Uint8List> _split(Uint8List buffer) {
    final parts = <Uint8List>[];
    var start = 0;
    for (var i = 0; i + _separator.length <= buffer.length; i++) {
      var match = true;
      for (var j = 0; j < _separator.length; j++) {
        if (buffer[i + j] != _separator[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        parts.add(Uint8List.sublistView(buffer, start, i));
        start = i + _separator.length;
        i = start - 1;
      }
    }
    parts.add(Uint8List.sublistView(buffer, start));
    return parts;
  }

  /// Get human-readable explanation
  List<String> explain() {
    final lines = <String>[];
    if (list.isEmpty && unavailable.isEmpty) {
      return lines;
    }

    lines.add('Keys (${list.length + unavailable.length}):');
    for (final entry in list.entries) {
      lines.add('  - ${entry.key}${entry.value.revoked ? ' (revoked)' : ''}');
      for (final line in entry.value.explain()) {
        lines.add('    $line');
      }
    }
    for (final name in unavailable.keys) {
      lines.add('  - $name (not derived: algorithm not available)');
    }
    return lines;
  }
}
