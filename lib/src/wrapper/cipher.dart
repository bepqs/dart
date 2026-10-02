import 'dart:typed_data';
import 'package:pointycastle/export.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/gcm.dart';

/// Cipher algorithm identifiers
enum CipherAlgorithm {
  aes256gcm('AES-256-GCM', 32, 16, 16);

  final String name;
  final int keySize;
  final int ivSize;
  final int tagSize;

  const CipherAlgorithm(this.name, this.keySize, this.ivSize, this.tagSize);

  static CipherAlgorithm fromString(String name) {
    final upper = name.toUpperCase();
    return CipherAlgorithm.values.firstWhere(
      (algo) => algo.name == upper,
      orElse: () => throw ArgumentError('Unknown cipher algorithm: $name'),
    );
  }
}

/// Cipher encryptor interface
abstract class CipherEncryptor {
  void setAAD(Uint8List aad);
  Uint8List update(Uint8List data);
  Uint8List final_();
  Uint8List getAuthTag();
}

/// Cipher decryptor interface
abstract class CipherDecryptor {
  void setAuthTag(Uint8List tag);
  void setAAD(Uint8List aad);
  Uint8List update(Uint8List data);
  Uint8List final_();
}

/// AES-256-GCM Encryptor
class _AesGcmEncryptor implements CipherEncryptor {
  final GCMBlockCipher _cipher;
  final Uint8List _key;
  final Uint8List _iv;
  final List<Uint8List> _chunks = [];
  Uint8List? _aad;

  _AesGcmEncryptor(Uint8List key, Uint8List iv)
      : _key = Uint8List.fromList(key),
        _iv = Uint8List.fromList(iv),
        _cipher = GCMBlockCipher(AESEngine()) {
    _cipher.init(
      true, // encrypt
      AEADParameters(
        KeyParameter(key),
        128, // tag length in bits
        iv,
        Uint8List(0), // AAD will be set later if needed
      ),
    );
  }

  @override
  void setAAD(Uint8List aad) {
    _aad = aad;
  }

  @override
  Uint8List update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
    return Uint8List(0); // We'll process everything in final_
  }

  @override
  Uint8List final_() {
    // Concatenate all chunks
    var totalLen = 0;
    for (final chunk in _chunks) {
      totalLen += chunk.length;
    }
    final plaintext = Uint8List(totalLen);
    var offset = 0;
    for (final chunk in _chunks) {
      plaintext.setRange(offset, offset + chunk.length, chunk);
      offset += chunk.length;
    }

    // Re-init with AAD if set
    if (_aad != null) {
      _cipher.init(
        true,
        AEADParameters(
          KeyParameter(_key),
          128,
          _iv,
          _aad!,
        ),
      );
    }

    // Encrypt
    final ciphertext = Uint8List(plaintext.length + 16); // +16 for tag
    final len = _cipher.processBytes(plaintext, 0, plaintext.length, ciphertext, 0);
    _cipher.doFinal(ciphertext, len);

    // Return ciphertext without tag (tag is last 16 bytes)
    return Uint8List.fromList(ciphertext.sublist(0, ciphertext.length - 16));
  }

  @override
  Uint8List getAuthTag() {
    // The tag was appended to ciphertext in doFinal
    // We need to return it separately
    return _cipher.mac;
  }
}

/// AES-256-GCM Decryptor
class _AesGcmDecryptor implements CipherDecryptor {
  final Uint8List _key;
  final Uint8List _iv;
  final List<Uint8List> _chunks = [];
  Uint8List? _aad;
  Uint8List? _tag;

  _AesGcmDecryptor(this._key, this._iv);

  @override
  void setAuthTag(Uint8List tag) {
    _tag = tag;
  }

  @override
  void setAAD(Uint8List aad) {
    _aad = aad;
  }

  @override
  Uint8List update(Uint8List data) {
    _chunks.add(Uint8List.fromList(data));
    return Uint8List(0);
  }

  @override
  Uint8List final_() {
    if (_tag == null) {
      throw StateError('Auth tag not set');
    }

    // Concatenate all chunks
    var totalLen = 0;
    for (final chunk in _chunks) {
      totalLen += chunk.length;
    }
    final ciphertext = Uint8List(totalLen);
    var offset = 0;
    for (final chunk in _chunks) {
      ciphertext.setRange(offset, offset + chunk.length, chunk);
      offset += chunk.length;
    }

    // Append tag to ciphertext for GCM decryption
    final ciphertextWithTag = Uint8List(ciphertext.length + _tag!.length);
    ciphertextWithTag.setRange(0, ciphertext.length, ciphertext);
    ciphertextWithTag.setRange(ciphertext.length, ciphertextWithTag.length, _tag!);

    // Initialize cipher
    final cipher = GCMBlockCipher(AESEngine());
    cipher.init(
      false, // decrypt
      AEADParameters(
        KeyParameter(_key),
        128,
        _iv,
        _aad ?? Uint8List(0),
      ),
    );

    // Decrypt
    final plaintext = Uint8List(ciphertext.length);
    final len = cipher.processBytes(ciphertextWithTag, 0, ciphertextWithTag.length, plaintext, 0);
    cipher.doFinal(plaintext, len);

    return plaintext;
  }
}

/// Cipher wrapper providing unified interface
class Cipher {
  /// Create an encryptor for the given algorithm
  static CipherEncryptor encrypt(String algo, Uint8List key, Uint8List iv) {
    final algorithm = CipherAlgorithm.fromString(algo);
    switch (algorithm) {
      case CipherAlgorithm.aes256gcm:
        return _AesGcmEncryptor(key, iv);
    }
  }

  /// Create a decryptor for the given algorithm
  static CipherDecryptor decrypt(String algo, Uint8List key, Uint8List iv) {
    final algorithm = CipherAlgorithm.fromString(algo);
    switch (algorithm) {
      case CipherAlgorithm.aes256gcm:
        return _AesGcmDecryptor(key, iv);
    }
  }

  /// Encrypt data in one shot
  static ({Uint8List ciphertext, Uint8List tag}) encryptOneShot(
    String algo,
    Uint8List key,
    Uint8List iv,
    Uint8List plaintext,
    Uint8List aad,
  ) {
    final cipher = GCMBlockCipher(AESEngine());
    cipher.init(
      true,
      AEADParameters(KeyParameter(key), 128, iv, aad),
    );

    final ciphertextWithTag = Uint8List(plaintext.length + 16);
    var len = cipher.processBytes(plaintext, 0, plaintext.length, ciphertextWithTag, 0);
    cipher.doFinal(ciphertextWithTag, len);

    return (
      ciphertext: Uint8List.fromList(ciphertextWithTag.sublist(0, plaintext.length)),
      tag: cipher.mac,
    );
  }

  /// Decrypt data in one shot
  static Uint8List decryptOneShot(
    String algo,
    Uint8List key,
    Uint8List iv,
    Uint8List ciphertext,
    Uint8List tag,
    Uint8List aad,
  ) {
    final ciphertextWithTag = Uint8List(ciphertext.length + tag.length);
    ciphertextWithTag.setRange(0, ciphertext.length, ciphertext);
    ciphertextWithTag.setRange(ciphertext.length, ciphertextWithTag.length, tag);

    final cipher = GCMBlockCipher(AESEngine());
    cipher.init(
      false,
      AEADParameters(KeyParameter(key), 128, iv, aad),
    );

    final plaintext = Uint8List(ciphertext.length);
    var len = cipher.processBytes(ciphertextWithTag, 0, ciphertextWithTag.length, plaintext, 0);
    cipher.doFinal(plaintext, len);

    return plaintext;
  }
}
