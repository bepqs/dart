import 'dart:convert';
import 'dart:typed_data';
import 'config.dart';
import 'hybrid_key.dart';
import 'proto/packet.pb.dart' as proto;
import 'wrapper/cipher.dart';
import 'wrapper/hash.dart';

/// Separates the serialized keys of a locked key list, as in `keys.js`.
final _separator = Uint8List.fromList(utf8.encode('HP\n\n'));

/// One key of a wallet's key list: what the list stores, not the key itself.
class WalletKeyEntry {
  const WalletKeyEntry({required this.name, required this.version, this.revoked = false});

  /// The full name, `hyperproofK<version>://<name>:<position>`.
  final String name;
  final int version;
  final bool revoked;
}

/// Keys manager for wallets
/// Manages multiple HybridKeys with different versions
class Keys {
  /// Reference to parent wallet (provides IRV)
  final dynamic wallet;

  /// Map of key name to HybridKey
  final Map<String, HybridKey> list = {};

  Keys(this.wallet);

  /// The full name of a key, as `keys.js` names it:
  /// `hyperproofK<version>://<name>:<position>`.
  static String fullName(String name, int version, [int position = 0]) =>
      'hyperproofK$version://$name:$position';

  /// The entries of a key list in the format the JS library writes, as
  /// `fromWalletKeys()` in `keys.js`: `WalletKey` messages separated by
  /// `HP\n\n`, encrypted with the wallet's cipher under a hash of its IRV.
  /// Only the names are read; no key is derived. An absent or empty list
  /// reads as no entries. Throws [StateError] when the wallet is locked.
  ///
  /// This library's own writers ([lockList], [toWalletKeys]) do not write this
  /// format yet, so a list they wrote does not read here.
  Future<List<WalletKeyEntry>> fromWalletKeys(proto.WalletKeys? locked) async {
    final irv = wallet.irv as Uint8List?;
    if (irv == null || irv.isEmpty) {
      throw StateError('Wallet is locked');
    }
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

  /// Unlock/derive a key by name and version
  Future<HybridKey> unlock(String name, [int? version]) async {
    version ??= Config.keysWalletDefaultVersion;
    
    final rname = 'hyperproofK$version://$name:0';
    
    if (list.containsKey(rname)) {
      return list[rname]!;
    }

    final key = HybridKey();
    key.keyName = rname;
    
    // Get IRV from wallet
    final irv = wallet.irv as Uint8List;
    if (irv.isEmpty) {
      throw StateError('Wallet IRV not available');
    }

    await key.unlock(name, irv, version);
    list[rname] = key;

    return key;
  }

  /// Get an existing key by name and version
  HybridKey? get(String name, [int? version]) {
    version ??= Config.keysWalletDefaultVersion;
    final rname = 'hyperproofK$version://$name:0';
    return list[rname];
  }

  /// Remove a key by name and version
  void remove(String name, [int? version]) {
    version ??= Config.keysWalletDefaultVersion;
    final rname = 'hyperproofK$version://$name:0';
    
    if (list.containsKey(rname)) {
      list[rname]!.lock();
      list.remove(rname);
    }
  }

  /// Get the key with highest priority
  HybridKey? best() {
    if (list.isEmpty) return null;

    HybridKey? bestKey;
    int bestPriority = -1;

    for (final key in list.values) {
      if (key.config != null && key.config!.priority > bestPriority) {
        bestPriority = key.config!.priority;
        bestKey = key;
      }
    }

    return bestKey;
  }

  /// Find a compatible key pair for agreement
  ({HybridKey tx, HybridKey rx})? agreement(HybridKey receiver) {
    for (final key in list.values) {
      if (key.config?.version == receiver.config?.version) {
        return (tx: key, rx: receiver);
      }
    }
    return null;
  }

  /// Generate all "world" keys (versions marked as world: true)
  Future<void> generateWorldKeys() async {
    for (final entry in Config.keysWalletVersions.entries) {
      if (entry.value.world) {
        await unlock('main', entry.key);
      }
    }
  }

  /// Lock all keys and return wallet keys state
  Future<Uint8List> lockList() async {
    // Serialize the list of key names for reconstruction
    final names = <String>[];
    for (final key in list.values) {
      if (key.keyName != null) {
        names.add(key.keyName!);
        key.lock();
      }
    }
    
    return Uint8List.fromList(names.join('\n').codeUnits);
  }

  /// Get the serialized wallet keys (names only)
  Future<Uint8List> toWalletKeys() async {
    final names = <String>[];
    for (final key in list.values) {
      if (key.keyName != null) {
        names.add(key.keyName!);
      }
    }
    return Uint8List.fromList(names.join('\n').codeUnits);
  }

  /// Unlock keys from serialized state
  Future<void> unlockList(Uint8List data) async {
    if (data.isEmpty) return;
    
    final namesStr = String.fromCharCodes(data);
    final names = namesStr.split('\n').where((n) => n.isNotEmpty).toList();
    
    for (final rname in names) {
      // Parse the key name: hyperproofK{version}://{name}:0
      final match = RegExp(r'hyperproofK(\d+)://(.+):0').firstMatch(rname);
      if (match != null) {
        final version = int.parse(match.group(1)!);
        final name = match.group(2)!;
        await unlock(name, version);
      }
    }
  }

  /// Get human-readable explanation
  List<String> explain() {
    final lines = <String>[];
    
    if (list.isEmpty) {
      return lines;
    }

    lines.add('Keys (${list.length}):');
    for (final entry in list.entries) {
      final key = entry.value;
      lines.add('  - ${entry.key}');
      for (final line in key.explain()) {
        lines.add('    $line');
      }
    }

    return lines;
  }
}
