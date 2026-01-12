import 'dart:typed_data';
import 'config.dart';
import 'hybrid_key.dart';

/// Keys manager for wallets
/// Manages multiple HybridKeys with different versions
class Keys {
  /// Reference to parent wallet (provides IRV)
  final dynamic wallet;
  
  /// Map of key name to HybridKey
  final Map<String, HybridKey> list = {};

  Keys(this.wallet);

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
