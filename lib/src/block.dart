import 'dart:typed_data';
import 'config.dart';
import 'hybrid_key.dart';
import 'keyslot.dart';
import 'pin.dart';
import 'proto/packet.pb.dart' as proto;
import 'wrapper/hash.dart';
import 'wrapper/cipher.dart';
import 'wrapper/rng.dart';

/// Block cipher for end-to-end encryption
class Block {
  /// Block configuration
  BlockVersion? config;
  
  /// Emitter (sender)
  dynamic emitter;
  
  /// Receiver
  dynamic receiver;

  Block([int? version]) {
    if (version != null) {
      config = Config.blockVersions[version];
    }
    config ??= Config.blockVersions[Config.blockDefaultVersion];
  }

  /// Set the emitter (sender)
  void setEmitter(dynamic key) {
    emitter = key;
  }

  /// Set the receiver
  void setReceiver(dynamic key) {
    receiver = key;
  }

  /// Encrypt a message
  Future<Uint8List> encrypt(Uint8List plaintext, [bool sign = false, int ctr = 0]) async {
    final iv = Rng.generate(config!.ivSize);
    final auth = Rng.generate(config!.ivSize);

    final packet = proto.Block(
      version: config!.version,
      iv: iv,
      auth: auth,
    );

    // Derive the encryption secret
    final sh = Hash.init(config!.hash);

    if (emitter is Keyslot) {
      final ks = emitter as Keyslot;
      if (ks.secret == null) {
        throw StateError('Keyslot is locked');
      }
      sh.update(ks.secret!);
    } else if (emitter is Pin) {
      final p = emitter as Pin;
      if (p.private_ == null) {
        throw StateError('Pin is locked');
      }
      sh.update(p.private_!);
    } else if (emitter is HybridKey) {
      final emitterKey = emitter as HybridKey;
      final receiverKey = receiver as HybridKey;
      
      if (emitterKey.config!.version != receiverKey.config!.version) {
        throw StateError(
          'Cannot encrypt: different versions tx=${emitterKey.config!.version} rx=${receiverKey.config!.version}',
        );
      }

      final derive = await emitterKey.encap(receiverKey, ctr, true);
      sh.update(derive.secret);
      packet.capsule = derive.capsule;
    }

    final finalSecret = sh.digest();

    // Encrypt
    final result = Cipher.encryptOneShot(
      config!.algo,
      finalSecret,
      iv,
      plaintext,
      auth,
    );
    packet.cipher = result.ciphertext;
    packet.tag = result.tag;

    // Sign if requested
    if (sign && emitter is HybridKey) {
      final signMsg = Hash.init(config!.hash);
      signMsg.update(auth);
      signMsg.update(result.ciphertext);
      final toSign = signMsg.digest();

      packet.checksum = toSign;
      packet.signature = await (emitter as HybridKey).sign(toSign);
    }

    final message = proto.Message(
      type: proto.MessageType.BLOCK,
      block: packet,
    );
    return message.writeToBuffer();
  }

  /// Decrypt a message
  Future<Uint8List> decrypt(Uint8List ciphertext, [bool checkSign = false]) async {
    final message = proto.Message.fromBuffer(ciphertext);
    if (message.type != proto.MessageType.BLOCK || !message.hasBlock()) {
      throw ArgumentError('Not a block');
    }

    final block = message.block;

    // Load version from ciphertext
    config = Config.blockVersions[block.version];
    if (config == null) {
      throw ArgumentError('Invalid version');
    }

    // Verify signature if requested
    if (checkSign) {
      if (block.checksum.isEmpty) {
        throw StateError('Too small checksum');
      }
      await (emitter as HybridKey).verify(
        Uint8List.fromList(block.checksum),
        Uint8List.fromList(block.signature),
      );
    }

    // Derive the decryption secret
    final sh = Hash.init(config!.hash);

    if (receiver is Keyslot) {
      final ks = receiver as Keyslot;
      if (ks.secret == null) {
        throw StateError('Keyslot is locked');
      }
      sh.update(ks.secret!);
    } else if (receiver is Pin) {
      final p = receiver as Pin;
      if (p.private_ == null) {
        throw StateError('Pin is locked');
      }
      sh.update(p.private_!);
    } else if (receiver is HybridKey) {
      final receiverKey = receiver as HybridKey;
      final emitterKey = emitter as HybridKey;
      
      final secret = await receiverKey.decap(emitterKey, Uint8List.fromList(block.capsule));
      sh.update(secret);
    }

    final finalSecret = sh.digest();

    // Decrypt
    return Cipher.decryptOneShot(
      config!.algo,
      finalSecret,
      Uint8List.fromList(block.iv),
      Uint8List.fromList(block.cipher),
      Uint8List.fromList(block.tag),
      Uint8List.fromList(block.auth),
    );
  }
}
