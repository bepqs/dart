/// Hyperproof Configuration
/// 
/// Defines versioned configurations for cryptographic agility

/// PIN version configuration
class PinVersion {
  final int version;
  final String kdf;
  final String hash;
  final int pubSize;

  const PinVersion({
    required this.version,
    required this.kdf,
    required this.hash,
    required this.pubSize,
  });
}

/// Machine Wallet version configuration
class MachineWalletVersion {
  final int version;
  final String hash;
  final String algo;
  final int psSize;
  final int ivSize;
  final int keySize;
  final int cipherSize;

  const MachineWalletVersion({
    required this.version,
    required this.hash,
    required this.algo,
    required this.psSize,
    required this.ivSize,
    required this.keySize,
    required this.cipherSize,
  });

  String explain() {
    return 'version=$version hash=$hash algo=$algo initial-vector=$ivSize key=$keySize cipher=$cipherSize';
  }
}

/// User Wallet version configuration
class UserWalletVersion {
  final int version;
  final String hash;
  final String algo;
  final String kdf;
  final int psSize;
  final int ivSize;
  final int irvSize;
  final int idSize;

  const UserWalletVersion({
    required this.version,
    required this.hash,
    required this.algo,
    required this.kdf,
    required this.psSize,
    required this.ivSize,
    required this.irvSize,
    required this.idSize,
  });

  String explain() {
    return 'version=$version hash=$hash cipher=$algo KDF=$kdf public-seed=$psSize initial-random-vector=$irvSize key-id=$idSize';
  }
}

/// Keys Wallet version configuration
class KeysWalletVersion {
  final int version;
  final int priority;
  final String hash;
  final List<String> algos;
  final String kxf;
  final bool pqc;
  final bool deprecated;
  final bool world;

  const KeysWalletVersion({
    required this.version,
    required this.priority,
    required this.hash,
    required this.algos,
    required this.kxf,
    required this.pqc,
    this.deprecated = false,
    this.world = false,
  });

  String explain() {
    return 'version=$version hash=$hash exchange=${algos.join("+")} KXF=$kxf post-quantum=${pqc ? "YES" : "NO"} priority=$priority${deprecated ? " DEPRECATED=YES" : ""}';
  }
}

/// Keyslot version configuration
class KeyslotVersion {
  final int version;
  final String hash;
  final String algo;
  final int secretSize;
  final int ivSize;

  const KeyslotVersion({
    required this.version,
    required this.hash,
    required this.algo,
    required this.secretSize,
    required this.ivSize,
  });
}

/// Block cipher version configuration
class BlockVersion {
  final int version;
  final String hash;
  final String algo;
  final int ivSize;

  const BlockVersion({
    required this.version,
    required this.hash,
    required this.algo,
    required this.ivSize,
  });
}

/// File cipher version configuration
class FileVersion {
  final int version;
  final String hash;
  final String algo;
  final int ivSize;

  const FileVersion({
    required this.version,
    required this.hash,
    required this.algo,
    required this.ivSize,
  });
}

/// Hyperproof Configuration
class Config {
  // PIN Versions
  static const Map<int, PinVersion> pinVersions = {
    10: PinVersion(version: 10, kdf: 'argon2id', hash: 'sha256', pubSize: 16),
    11: PinVersion(version: 11, kdf: 'argon2id', hash: 'blake2s256', pubSize: 16),
    12: PinVersion(version: 12, kdf: 'argon2id', hash: 'keccak256', pubSize: 16),
  };
  static const int pinDefaultVersion = 11;

  // Machine Wallet Versions
  static const Map<int, MachineWalletVersion> machineWalletVersions = {
    10: MachineWalletVersion(
      version: 10,
      hash: 'sha256',
      algo: 'AES-256-GCM',
      psSize: 16,
      ivSize: 16,
      keySize: 64,
      cipherSize: 128,
    ),
    11: MachineWalletVersion(
      version: 11,
      hash: 'blake2s256',
      algo: 'AES-256-GCM',
      psSize: 16,
      ivSize: 16,
      keySize: 64,
      cipherSize: 128,
    ),
    12: MachineWalletVersion(
      version: 12,
      hash: 'keccak256',
      algo: 'AES-256-GCM',
      psSize: 16,
      ivSize: 16,
      keySize: 64,
      cipherSize: 128,
    ),
  };
  static const int machineWalletDefaultVersion = 11;

  // User Wallet Versions
  static const Map<int, UserWalletVersion> userWalletVersions = {
    10: UserWalletVersion(
      version: 10,
      hash: 'sha256',
      algo: 'AES-256-GCM',
      kdf: 'argon2id',
      psSize: 16,
      ivSize: 16,
      irvSize: 64,
      idSize: 6,
    ),
    11: UserWalletVersion(
      version: 11,
      hash: 'blake2s256',
      algo: 'AES-256-GCM',
      kdf: 'argon2id',
      psSize: 16,
      ivSize: 16,
      irvSize: 64,
      idSize: 6,
    ),
    12: UserWalletVersion(
      version: 12,
      hash: 'keccak256',
      algo: 'AES-256-GCM',
      kdf: 'argon2id',
      psSize: 16,
      ivSize: 16,
      irvSize: 64,
      idSize: 6,
    ),
  };
  static const int userWalletDefaultVersion = 11;

  // Keys Wallet Versions
  static const Map<int, KeysWalletVersion> keysWalletVersions = {
    // Non-PQC
    10: KeysWalletVersion(
      version: 10,
      priority: 100,
      hash: 'sha256',
      algos: ['x25519', 'x448', 'ed448', 'ed25519'],
      kxf: 'hkh',
      pqc: false,
    ),
    11: KeysWalletVersion(
      version: 11,
      priority: 101,
      hash: 'sha256',
      algos: ['x25519', 'x448', 'ed448', 'ed25519'],
      kxf: 'hkdf',
      pqc: false,
    ),
    12: KeysWalletVersion(
      version: 12,
      priority: 102,
      hash: 'blake2s256',
      algos: ['x25519', 'x448', 'ed448', 'ed25519'],
      kxf: 'hkdf',
      pqc: false,
      world: true,
    ),
    13: KeysWalletVersion(
      version: 13,
      priority: 103,
      hash: 'keccak256',
      algos: ['x25519', 'x448', 'ed448', 'ed25519'],
      kxf: 'hkdf',
      pqc: false,
    ),
    // PQC
    20: KeysWalletVersion(
      version: 20,
      priority: 200,
      hash: 'sha256',
      algos: ['x25519', 'kyber768', 'ed25519', 'dilithium65'],
      kxf: 'hkh',
      pqc: true,
    ),
    21: KeysWalletVersion(
      version: 21,
      priority: 201,
      hash: 'sha256',
      algos: ['x25519', 'kyber768', 'ed25519', 'dilithium65'],
      kxf: 'hkdf',
      pqc: true,
    ),
    22: KeysWalletVersion(
      version: 22,
      priority: 202,
      hash: 'blake2s256',
      algos: ['x25519', 'kyber768', 'ed25519', 'dilithium65'],
      kxf: 'hkdf',
      pqc: true,
      world: true,
    ),
    23: KeysWalletVersion(
      version: 23,
      priority: 203,
      hash: 'keccak256',
      algos: ['x25519', 'kyber768', 'ed25519', 'dilithium65'],
      kxf: 'hkdf',
      pqc: true,
    ),
  };
  static const int keysWalletDefaultVersion = 22;

  // Keyslot Versions
  static const Map<int, KeyslotVersion> keyslotVersions = {
    10: KeyslotVersion(
      version: 10,
      hash: 'sha256',
      algo: 'AES-256-GCM',
      secretSize: 128,
      ivSize: 16,
    ),
    11: KeyslotVersion(
      version: 11,
      hash: 'blake2s256',
      algo: 'AES-256-GCM',
      secretSize: 128,
      ivSize: 16,
    ),
    12: KeyslotVersion(
      version: 12,
      hash: 'keccak256',
      algo: 'AES-256-GCM',
      secretSize: 128,
      ivSize: 16,
    ),
  };
  static const int keyslotDefaultVersion = 10;

  // Block Versions
  static const Map<int, BlockVersion> blockVersions = {
    10: BlockVersion(version: 10, hash: 'sha256', algo: 'AES-256-GCM', ivSize: 16),
    11: BlockVersion(version: 11, hash: 'blake2s256', algo: 'AES-256-GCM', ivSize: 16),
    12: BlockVersion(version: 12, hash: 'keccak256', algo: 'AES-256-GCM', ivSize: 16),
  };
  static const int blockDefaultVersion = 11;

  // File Versions
  static const Map<int, FileVersion> fileVersions = {
    10: FileVersion(version: 10, hash: 'sha256', algo: 'AES-256-GCM', ivSize: 16),
    11: FileVersion(version: 11, hash: 'blake2s256', algo: 'AES-256-GCM', ivSize: 16),
    12: FileVersion(version: 12, hash: 'keccak256', algo: 'AES-256-GCM', ivSize: 16),
  };
  static const int fileDefaultVersion = 11;
}
