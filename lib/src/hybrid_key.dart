import 'dart:convert';
import 'dart:typed_data';
import 'config.dart';
import 'proto/packet.pb.dart' as proto;
import 'wrapper/hash.dart';
import 'wrapper/hmac.dart';
import 'wrapper/drbg.dart';
import 'wrapper/kxf.dart';
import 'wrapper/rng.dart';
import 'keys/key_algorithm.dart';
import 'keys/x25519.dart';
import 'keys/ed25519.dart';
import 'keys/x448.dart';
import 'keys/ed448.dart';
import 'keys/kyber768.dart';
import 'keys/dilithium65.dart';

/// Factory function to create key algorithm instances
KeyAlgorithm _createKeyAlgorithm(String name) {
  switch (name.toLowerCase()) {
    case 'x25519':
      return X25519Key();
    case 'ed25519':
      return Ed25519Key();
    case 'x448':
      return X448Key();
    case 'ed448':
      return Ed448Key();
    case 'kyber768':
      return Kyber768Key();
    case 'dilithium65':
      return Dilithium65Key();
    default:
      throw ArgumentError('Unknown key algorithm: $name');
  }
}

/// HybridKey - Combines multiple cryptographic algorithms for hybrid security
class HybridKey {
  /// Entity type identifier
  final String type = 'key';
  
  /// Key configuration
  KeysWalletVersion? config;
  
  /// List of algorithm instances
  List<KeyAlgorithm> algos = [];
  
  /// Key identifier (hash of public keys)
  Uint8List? id;
  
  /// Nonce used for derivation
  Uint8List? nonce;
  
  /// Entropy for key derivation
  Uint8List? entropy;
  
  /// DRBG instance for deterministic generation
  Drbg? rand;

  /// Key name (for wallet storage)
  String? keyName;

  /// Revoked in its wallet's key list: kept, but no longer used.
  bool revoked = false;

  /// Build the key ID from all public keys
  Future<void> _buildId() async {
    final h = Hash.init(config!.hash);
    for (final algo in algos) {
      if (algo.pk != null) {
        h.update(algo.pk!);
      }
    }
    id = h.digest();
  }

  /// Unlock/derive the key from nonce and IRV
  Future<void> unlock(String nonceName, Uint8List irv, [int? version]) async {
    // Prepare configuration
    if (version != null) {
      config = Config.keysWalletVersions[version];
    }
    config ??= Config.keysWalletVersions[Config.keysWalletDefaultVersion];

    algos = [];

    // Create instances of algorithms
    for (final algoName in config!.algos) {
      final algo = _createKeyAlgorithm(algoName);
      algo.key = this;
      algos.add(algo);
    }

    // Hash the nonce, then derive the entropy with it
    final seed = _seed(config!, nonceName, irv);
    nonce = seed.nonce;
    entropy = seed.entropy;

    // Prepare DRBG
    rand = await Drbg.create(config!.hash, entropy!, nonce!);

    // Unlock all algorithms
    for (final algo in algos) {
      await algo.unlock();
    }

    await _buildId();
  }

  /// Lock the key (clear sensitive material)
  void lock() {
    for (final algo in algos) {
      algo.lock();
    }
    entropy = null;
    nonce = null;
    rand = null;
  }

  /// Get the plaintext secret for storage
  Future<Uint8List> getSecret() async {
    if (rand == null) {
      throw StateError('Key locked');
    }

    final packet = proto.HybridKeySecret()
      ..version = config!.version
      ..nonce = nonce!
      ..entropy = entropy!;

    final message = proto.Message(
      type: proto.MessageType.HYBRID_KEY_SECRET,
      hybridKeySecret: packet,
    );
    return message.writeToBuffer();
  }

  /// The secret that [unlock] with the same arguments, then [getSecret],
  /// returns, without deriving the algorithm keys. A secret is all a voucher
  /// carries, so this also works for the versions whose algorithms this
  /// library cannot derive yet (X448 and Ed448, in versions 10 to 13).
  ///
  /// [nonceName] is the key's full name, as keys.js passes it
  /// (`Keys.fullName`). Where [unlock] falls back to the default version for
  /// an unknown [version], this throws [ArgumentError].
  static Future<Uint8List> secretFor(String nonceName, Uint8List irv, int version) async {
    final config = Config.keysWalletVersions[version];
    if (config == null) {
      throw ArgumentError('Unknown key version $version');
    }
    final seed = _seed(config, nonceName, irv);

    final packet = proto.HybridKeySecret()
      ..version = config.version
      ..nonce = seed.nonce
      ..entropy = seed.entropy;

    final message = proto.Message(
      type: proto.MessageType.HYBRID_KEY_SECRET,
      hybridKeySecret: packet,
    );
    return message.writeToBuffer();
  }

  /// What a key is derived from: the nonce, a hash of the version and
  /// [nonceName], and the entropy, an HMAC of the nonce and [nonceName] keyed
  /// with [irv].
  static ({Uint8List nonce, Uint8List entropy}) _seed(
    KeysWalletVersion config,
    String nonceName,
    Uint8List irv,
  ) {
    final nh = Hash.init(config.hash);
    nh.update(Uint8List.fromList(utf8.encode('${config.version}')));
    nh.update(Uint8List.fromList(utf8.encode(nonceName)));
    final nonce = nh.digest();

    final sh = Hmac.create(config.hash, irv);
    sh.update(nonce);
    sh.update(Uint8List.fromList(utf8.encode(nonceName)));
    return (nonce: nonce, entropy: sh.digest());
  }

  /// Set the key from plaintext secret
  Future<void> setSecret(Uint8List buffer) async {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.HYBRID_KEY_SECRET || !message.hasHybridKeySecret()) {
      throw ArgumentError('Invalid key secret type');
    }

    final packet = message.hybridKeySecret;

    config = Config.keysWalletVersions[packet.version];
    if (config == null) {
      throw ArgumentError('No configuration found');
    }

    algos = [];

    // Create instances of algorithms
    for (final algoName in config!.algos) {
      final algo = _createKeyAlgorithm(algoName);
      algo.key = this;
      algos.add(algo);
    }

    nonce = Uint8List.fromList(packet.nonce);
    entropy = Uint8List.fromList(packet.entropy);

    // Prepare DRBG
    rand = await Drbg.create(config!.hash, entropy!, nonce!);

    // Unlock all algorithms
    for (final algo in algos) {
      await algo.unlock();
    }

    await _buildId();
  }

  /// Pack to HybridKey protocol message
  Future<proto.HybridKey> pack() async {
    final packet = proto.HybridKey()..version = config!.version;

    for (final algo in algos) {
      packet.keys.add(await algo.toBuffer());
    }

    return packet;
  }

  /// Unpack from HybridKey protocol message
  Future<void> unpack(proto.HybridKey hybridKey) async {
    final version = hybridKey.version;

    config = Config.keysWalletVersions[version];
    if (config == null) {
      throw ArgumentError('Unsupported version $version key');
    }

    if (hybridKey.keys.length != config!.algos.length) {
      throw ArgumentError('Not enough keys');
    }

    algos = [];
    var idx = 0;
    for (final algoName in config!.algos) {
      final algo = _createKeyAlgorithm(algoName);
      algo.key = this;
      await algo.fromBuffer(Uint8List.fromList(hybridKey.keys[idx]));
      algos.add(algo);
      idx++;
    }

    await _buildId();
  }

  /// Export public key to buffer
  Future<Uint8List> toBuffer([bool noMessage = false]) async {
    final packet = await pack();

    if (noMessage) {
      return packet.writeToBuffer();
    }

    final message = proto.Message(
      type: proto.MessageType.HYBRID_KEY,
      hybridKey: packet,
    );
    return message.writeToBuffer();
  }

  /// Import public key from buffer
  Future<void> fromBuffer(Uint8List buffer) async {
    final message = proto.Message.fromBuffer(buffer);
    if (message.type != proto.MessageType.HYBRID_KEY || !message.hasHybridKey()) {
      throw ArgumentError('Not a hybrid key');
    }

    final hybridKey = message.hybridKey;

    await unpack(hybridKey);
  }

  /// Sign a message hash
  Future<Uint8List> sign(Uint8List msgHash) async {
    final packet = proto.HybridSign()..version = config!.version;

    for (final algo in algos) {
      if (!algo.forDSA) continue;
      final sig = await algo.sign(msgHash);
      packet.keys.add(sig);
    }

    final message = proto.Message(
      type: proto.MessageType.HYBRID_SIGN,
      hybridSign: packet,
    );
    return message.writeToBuffer();
  }

  /// Verify a signature
  Future<void> verify(Uint8List msgHash, Uint8List signature) async {
    final message = proto.Message.fromBuffer(signature);
    if (message.type != proto.MessageType.HYBRID_SIGN || !message.hasHybridSign()) {
      throw ArgumentError('Not a signature');
    }

    final hybridSign = message.hybridSign;
    if (hybridSign == null) {
      throw ArgumentError('No signature');
    }

    if (config!.version != hybridSign.version) {
      throw ArgumentError(
        'This hybrid key cannot verify v${hybridSign.version} key',
      );
    }

    var idx = 0;
    for (final algo in algos) {
      if (!algo.forDSA) continue;
      await algo.verify(msgHash, Uint8List.fromList(hybridSign.keys[idx]));
      idx++;
    }
  }

  /// Encapsulate a shared secret to destination
  Future<({Uint8List capsule, Uint8List secret})> encap(
    HybridKey destination, [
    int ctr = 0,
    bool noPublic = false,
  ]) async {
    if (destination.config!.version != config!.version) {
      throw ArgumentError('Invalid destination configuration version');
    }

    final packet = proto.Capsule()..version = config!.version;

    final salt = Rng.generate(32);
    packet.salt = salt;

    if (!noPublic) {
      packet.emitter = await pack();
      packet.receiver = await destination.pack();
    }

    final sh = Kxf.init(config!.kxf, config!.hash, salt);

    // Add the counter
    sh.update(Uint8List.fromList([ctr]));

    var idx = 0;
    for (final algo in algos) {
      if (algo.forDH) {
        final secret = await algo.derive(destination.algos[idx]);
        sh.update(secret);
      } else if (algo.forKEM) {
        final kem = await algo.encap(destination.algos[idx]);
        sh.update(kem.secret);
        packet.ciphertext.add(kem.capsule);
      }
      idx++;
    }

    final message = proto.Message(
      type: proto.MessageType.CAPSULE,
      capsule: packet,
    );

    return (
      capsule: message.writeToBuffer(),
      secret: sh.digest(),
    );
  }

  /// Decapsulate a shared secret from source
  Future<Uint8List> decap(HybridKey source, Uint8List capsuleBuffer, [int ctr = 0]) async {
    if (source.config!.version != config!.version) {
      throw ArgumentError('Invalid source configuration version');
    }

    final message = proto.Message.fromBuffer(capsuleBuffer);
    if (message.type != proto.MessageType.CAPSULE || !message.hasCapsule()) {
      throw ArgumentError('Invalid message type');
    }

    final capsule = message.capsule;

    final sh = Kxf.init(config!.kxf, config!.hash, Uint8List.fromList(capsule.salt));

    // Add the counter
    sh.update(Uint8List.fromList([ctr]));

    var idx = 0;
    var cipherTextIdx = 0;
    for (final algo in algos) {
      if (algo.forDH) {
        final secret = await algo.derive(source.algos[idx]);
        sh.update(secret);
      } else if (algo.forKEM) {
        final kem = await algo.decap(Uint8List.fromList(capsule.ciphertext[cipherTextIdx]));
        sh.update(kem);
        cipherTextIdx++;
      }
      idx++;
    }

    return sh.digest();
  }

  /// Get human-readable explanation
  List<String> explain() {
    final lines = <String>[];

    lines.add('ID: ${id != null ? _bytesToHex(id!) : "N/A"}');
    lines.add('Configuration: ${config?.explain() ?? "N/A"}');
    lines.add('State: ${entropy != null ? "UNLOCKED" : "LOCKED"}');
    if (nonce != null) {
      lines.add('Nonce: ${_bytesToBase64(nonce!)}');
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
