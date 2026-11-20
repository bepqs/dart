//
//  Generated code. Do not modify.
//  source: packet.proto
//
// @dart = 2.12

// ignore_for_file: annotate_overrides, camel_case_types, comment_references
// ignore_for_file: constant_identifier_names, library_prefixes
// ignore_for_file: non_constant_identifier_names, prefer_final_fields
// ignore_for_file: unnecessary_import, unnecessary_this, unused_import

import 'dart:core' as $core;

import 'package:fixnum/fixnum.dart' as $fixnum;
import 'package:protobuf/protobuf.dart' as $pb;

import 'packet.pbenum.dart';

export 'packet.pbenum.dart';

/// Key Hybridation part
class HybridKeySecret extends $pb.GeneratedMessage {
  factory HybridKeySecret({
    $core.int? version,
    $core.List<$core.int>? nonce,
    $core.List<$core.int>? entropy,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (nonce != null) {
      $result.nonce = nonce;
    }
    if (entropy != null) {
      $result.entropy = entropy;
    }
    return $result;
  }
  HybridKeySecret._() : super();
  factory HybridKeySecret.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory HybridKeySecret.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'HybridKeySecret',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'nonce', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(3, _omitFieldNames ? '' : 'entropy', $pb.PbFieldType.OY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  HybridKeySecret clone() => HybridKeySecret()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  HybridKeySecret copyWith(void Function(HybridKeySecret) updates) =>
      super.copyWith((message) => updates(message as HybridKeySecret))
          as HybridKeySecret;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static HybridKeySecret create() => HybridKeySecret._();
  HybridKeySecret createEmptyInstance() => create();
  static $pb.PbList<HybridKeySecret> createRepeated() =>
      $pb.PbList<HybridKeySecret>();
  @$core.pragma('dart2js:noInline')
  static HybridKeySecret getDefault() => _defaultInstance ??=
      $pb.GeneratedMessage.$_defaultFor<HybridKeySecret>(create);
  static HybridKeySecret? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get nonce => $_getN(1);
  @$pb.TagNumber(2)
  set nonce($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasNonce() => $_has(1);
  @$pb.TagNumber(2)
  void clearNonce() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<$core.int> get entropy => $_getN(2);
  @$pb.TagNumber(3)
  set entropy($core.List<$core.int> v) {
    $_setBytes(2, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasEntropy() => $_has(2);
  @$pb.TagNumber(3)
  void clearEntropy() => clearField(3);
}

class HybridKey extends $pb.GeneratedMessage {
  factory HybridKey({
    $core.int? version,
    $core.Iterable<$core.List<$core.int>>? keys,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (keys != null) {
      $result.keys.addAll(keys);
    }
    return $result;
  }
  HybridKey._() : super();
  factory HybridKey.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory HybridKey.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'HybridKey',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..p<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'keys', $pb.PbFieldType.PY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  HybridKey clone() => HybridKey()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  HybridKey copyWith(void Function(HybridKey) updates) =>
      super.copyWith((message) => updates(message as HybridKey)) as HybridKey;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static HybridKey create() => HybridKey._();
  HybridKey createEmptyInstance() => create();
  static $pb.PbList<HybridKey> createRepeated() => $pb.PbList<HybridKey>();
  @$core.pragma('dart2js:noInline')
  static HybridKey getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<HybridKey>(create);
  static HybridKey? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.List<$core.int>> get keys => $_getList(1);
}

/// Hybrid signature part
class HybridSign extends $pb.GeneratedMessage {
  factory HybridSign({
    $core.int? version,
    $core.Iterable<$core.List<$core.int>>? keys,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (keys != null) {
      $result.keys.addAll(keys);
    }
    return $result;
  }
  HybridSign._() : super();
  factory HybridSign.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory HybridSign.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'HybridSign',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..p<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'keys', $pb.PbFieldType.PY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  HybridSign clone() => HybridSign()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  HybridSign copyWith(void Function(HybridSign) updates) =>
      super.copyWith((message) => updates(message as HybridSign)) as HybridSign;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static HybridSign create() => HybridSign._();
  HybridSign createEmptyInstance() => create();
  static $pb.PbList<HybridSign> createRepeated() => $pb.PbList<HybridSign>();
  @$core.pragma('dart2js:noInline')
  static HybridSign getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<HybridSign>(create);
  static HybridSign? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.List<$core.int>> get keys => $_getList(1);
}

/// Wallet Keys
class WalletKeySecret extends $pb.GeneratedMessage {
  factory WalletKeySecret({
    $core.int? version,
    $core.String? type,
    $core.List<$core.int>? pubSeed,
    $core.List<$core.int>? irv,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (type != null) {
      $result.type = type;
    }
    if (pubSeed != null) {
      $result.pubSeed = pubSeed;
    }
    if (irv != null) {
      $result.irv = irv;
    }
    return $result;
  }
  WalletKeySecret._() : super();
  factory WalletKeySecret.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory WalletKeySecret.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'WalletKeySecret',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..aOS(2, _omitFieldNames ? '' : 'type')
    ..a<$core.List<$core.int>>(3, _omitFieldNames ? '' : 'pubSeed', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(4, _omitFieldNames ? '' : 'irv', $pb.PbFieldType.OY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  WalletKeySecret clone() => WalletKeySecret()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  WalletKeySecret copyWith(void Function(WalletKeySecret) updates) =>
      super.copyWith((message) => updates(message as WalletKeySecret))
          as WalletKeySecret;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static WalletKeySecret create() => WalletKeySecret._();
  WalletKeySecret createEmptyInstance() => create();
  static $pb.PbList<WalletKeySecret> createRepeated() =>
      $pb.PbList<WalletKeySecret>();
  @$core.pragma('dart2js:noInline')
  static WalletKeySecret getDefault() => _defaultInstance ??=
      $pb.GeneratedMessage.$_defaultFor<WalletKeySecret>(create);
  static WalletKeySecret? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.String get type => $_getSZ(1);
  @$pb.TagNumber(2)
  set type($core.String v) {
    $_setString(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasType() => $_has(1);
  @$pb.TagNumber(2)
  void clearType() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<$core.int> get pubSeed => $_getN(2);
  @$pb.TagNumber(3)
  set pubSeed($core.List<$core.int> v) {
    $_setBytes(2, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasPubSeed() => $_has(2);
  @$pb.TagNumber(3)
  void clearPubSeed() => clearField(3);

  @$pb.TagNumber(4)
  $core.List<$core.int> get irv => $_getN(3);
  @$pb.TagNumber(4)
  set irv($core.List<$core.int> v) {
    $_setBytes(3, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasIrv() => $_has(3);
  @$pb.TagNumber(4)
  void clearIrv() => clearField(4);
}

class WalletKeyPublic extends $pb.GeneratedMessage {
  factory WalletKeyPublic({
    $core.Iterable<HybridKey>? keys,
  }) {
    final $result = create();
    if (keys != null) {
      $result.keys.addAll(keys);
    }
    return $result;
  }
  WalletKeyPublic._() : super();
  factory WalletKeyPublic.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory WalletKeyPublic.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'WalletKeyPublic',
      createEmptyInstance: create)
    ..pc<HybridKey>(1, _omitFieldNames ? '' : 'keys', $pb.PbFieldType.PM,
        subBuilder: HybridKey.create)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  WalletKeyPublic clone() => WalletKeyPublic()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  WalletKeyPublic copyWith(void Function(WalletKeyPublic) updates) =>
      super.copyWith((message) => updates(message as WalletKeyPublic))
          as WalletKeyPublic;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static WalletKeyPublic create() => WalletKeyPublic._();
  WalletKeyPublic createEmptyInstance() => create();
  static $pb.PbList<WalletKeyPublic> createRepeated() =>
      $pb.PbList<WalletKeyPublic>();
  @$core.pragma('dart2js:noInline')
  static WalletKeyPublic getDefault() => _defaultInstance ??=
      $pb.GeneratedMessage.$_defaultFor<WalletKeyPublic>(create);
  static WalletKeyPublic? _defaultInstance;

  @$pb.TagNumber(1)
  $core.List<HybridKey> get keys => $_getList(0);
}

class WalletKey extends $pb.GeneratedMessage {
  factory WalletKey({
    $core.int? version,
    $core.String? name,
    $core.bool? revoked,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (name != null) {
      $result.name = name;
    }
    if (revoked != null) {
      $result.revoked = revoked;
    }
    return $result;
  }
  WalletKey._() : super();
  factory WalletKey.fromBuffer($core.List<$core.int> i, [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) => create()..mergeFromBuffer(i, r);
  factory WalletKey.fromJson($core.String i, [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) => create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(_omitMessageNames ? '' : 'WalletKey', createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..aOS(2, _omitFieldNames ? '' : 'name')
    ..aOB(3, _omitFieldNames ? '' : 'revoked')
    ..hasRequiredFields = false
  ;

  @$core.Deprecated(
  'Using this can add significant overhead to your binary. '
  'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
  'Will be removed in next major version')
  WalletKey clone() => WalletKey()..mergeFromMessage(this);
  @$core.Deprecated(
  'Using this can add significant overhead to your binary. '
  'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
  'Will be removed in next major version')
  WalletKey copyWith(void Function(WalletKey) updates) => super.copyWith((message) => updates(message as WalletKey)) as WalletKey;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static WalletKey create() => WalletKey._();
  WalletKey createEmptyInstance() => create();
  static $pb.PbList<WalletKey> createRepeated() => $pb.PbList<WalletKey>();
  @$core.pragma('dart2js:noInline')
  static WalletKey getDefault() => _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<WalletKey>(create);
  static WalletKey? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) { $_setSignedInt32(0, v); }
  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.String get name => $_getSZ(1);
  @$pb.TagNumber(2)
  set name($core.String v) { $_setString(1, v); }
  @$pb.TagNumber(2)
  $core.bool hasName() => $_has(1);
  @$pb.TagNumber(2)
  void clearName() => clearField(2);

  @$pb.TagNumber(3)
  $core.bool get revoked => $_getBF(2);
  @$pb.TagNumber(3)
  set revoked($core.bool v) { $_setBool(2, v); }
  @$pb.TagNumber(3)
  $core.bool hasRevoked() => $_has(2);
  @$pb.TagNumber(3)
  void clearRevoked() => clearField(3);
}

class WalletKeys extends $pb.GeneratedMessage {
  factory WalletKeys({
    $core.List<$core.int>? iv,
    $core.List<$core.int>? auth,
    $core.List<$core.int>? tag,
    $core.List<$core.int>? cipher,
  }) {
    final $result = create();
    if (iv != null) {
      $result.iv = iv;
    }
    if (auth != null) {
      $result.auth = auth;
    }
    if (tag != null) {
      $result.tag = tag;
    }
    if (cipher != null) {
      $result.cipher = cipher;
    }
    return $result;
  }
  WalletKeys._() : super();
  factory WalletKeys.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory WalletKeys.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'WalletKeys',
      createEmptyInstance: create)
    ..a<$core.List<$core.int>>(1, _omitFieldNames ? '' : 'iv', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'auth', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(3, _omitFieldNames ? '' : 'tag', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(4, _omitFieldNames ? '' : 'cipher', $pb.PbFieldType.OY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  WalletKeys clone() => WalletKeys()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  WalletKeys copyWith(void Function(WalletKeys) updates) =>
      super.copyWith((message) => updates(message as WalletKeys)) as WalletKeys;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static WalletKeys create() => WalletKeys._();
  WalletKeys createEmptyInstance() => create();
  static $pb.PbList<WalletKeys> createRepeated() => $pb.PbList<WalletKeys>();
  @$core.pragma('dart2js:noInline')
  static WalletKeys getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<WalletKeys>(create);
  static WalletKeys? _defaultInstance;

  @$pb.TagNumber(1)
  $core.List<$core.int> get iv => $_getN(0);
  @$pb.TagNumber(1)
  set iv($core.List<$core.int> v) {
    $_setBytes(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasIv() => $_has(0);
  @$pb.TagNumber(1)
  void clearIv() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get auth => $_getN(1);
  @$pb.TagNumber(2)
  set auth($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasAuth() => $_has(1);
  @$pb.TagNumber(2)
  void clearAuth() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<$core.int> get tag => $_getN(2);
  @$pb.TagNumber(3)
  set tag($core.List<$core.int> v) {
    $_setBytes(2, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasTag() => $_has(2);
  @$pb.TagNumber(3)
  void clearTag() => clearField(3);

  @$pb.TagNumber(4)
  $core.List<$core.int> get cipher => $_getN(3);
  @$pb.TagNumber(4)
  set cipher($core.List<$core.int> v) {
    $_setBytes(3, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasCipher() => $_has(3);
  @$pb.TagNumber(4)
  void clearCipher() => clearField(4);
}

/// Machine Wallet part
class MachineWallet extends $pb.GeneratedMessage {
  factory MachineWallet({
    $core.int? version,
    $core.List<$core.int>? ps,
    $core.List<$core.int>? iv,
    $core.List<$core.int>? auth,
    $core.List<$core.int>? tag,
    $core.List<$core.int>? cipher,
    WalletKeys? keys,
    $core.String? name,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (ps != null) {
      $result.ps = ps;
    }
    if (iv != null) {
      $result.iv = iv;
    }
    if (auth != null) {
      $result.auth = auth;
    }
    if (tag != null) {
      $result.tag = tag;
    }
    if (cipher != null) {
      $result.cipher = cipher;
    }
    if (keys != null) {
      $result.keys = keys;
    }
    if (name != null) {
      $result.name = name;
    }
    return $result;
  }
  MachineWallet._() : super();
  factory MachineWallet.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory MachineWallet.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'MachineWallet',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'ps', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(3, _omitFieldNames ? '' : 'iv', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(4, _omitFieldNames ? '' : 'auth', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(5, _omitFieldNames ? '' : 'tag', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(6, _omitFieldNames ? '' : 'cipher', $pb.PbFieldType.OY)
    ..aOM<WalletKeys>(7, _omitFieldNames ? '' : 'keys', subBuilder: WalletKeys.create)
    ..aOS(8, _omitFieldNames ? '' : 'name')
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  MachineWallet clone() => MachineWallet()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  MachineWallet copyWith(void Function(MachineWallet) updates) =>
      super.copyWith((message) => updates(message as MachineWallet))
          as MachineWallet;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static MachineWallet create() => MachineWallet._();
  MachineWallet createEmptyInstance() => create();
  static $pb.PbList<MachineWallet> createRepeated() =>
      $pb.PbList<MachineWallet>();
  @$core.pragma('dart2js:noInline')
  static MachineWallet getDefault() => _defaultInstance ??=
      $pb.GeneratedMessage.$_defaultFor<MachineWallet>(create);
  static MachineWallet? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get ps => $_getN(1);
  @$pb.TagNumber(2)
  set ps($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasPs() => $_has(1);
  @$pb.TagNumber(2)
  void clearPs() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<$core.int> get iv => $_getN(2);
  @$pb.TagNumber(3)
  set iv($core.List<$core.int> v) {
    $_setBytes(2, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasIv() => $_has(2);
  @$pb.TagNumber(3)
  void clearIv() => clearField(3);

  @$pb.TagNumber(4)
  $core.List<$core.int> get auth => $_getN(3);
  @$pb.TagNumber(4)
  set auth($core.List<$core.int> v) {
    $_setBytes(3, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasAuth() => $_has(3);
  @$pb.TagNumber(4)
  void clearAuth() => clearField(4);

  @$pb.TagNumber(5)
  $core.List<$core.int> get tag => $_getN(4);
  @$pb.TagNumber(5)
  set tag($core.List<$core.int> v) {
    $_setBytes(4, v);
  }

  @$pb.TagNumber(5)
  $core.bool hasTag() => $_has(4);
  @$pb.TagNumber(5)
  void clearTag() => clearField(5);

  @$pb.TagNumber(6)
  $core.List<$core.int> get cipher => $_getN(5);
  @$pb.TagNumber(6)
  set cipher($core.List<$core.int> v) {
    $_setBytes(5, v);
  }

  @$pb.TagNumber(6)
  $core.bool hasCipher() => $_has(5);
  @$pb.TagNumber(6)
  void clearCipher() => clearField(6);

  @$pb.TagNumber(7)
  WalletKeys get keys => $_getN(6);
  @$pb.TagNumber(7)
  set keys(WalletKeys v) {
    setField(7, v);
  }

  @$pb.TagNumber(7)
  $core.bool hasKeys() => $_has(6);
  @$pb.TagNumber(7)
  void clearKeys() => clearField(7);
  @$pb.TagNumber(7)
  WalletKeys ensureKeys() => $_ensure(6);

  @$pb.TagNumber(8)
  $core.String get name => $_getSZ(7);
  @$pb.TagNumber(8)
  set name($core.String v) {
    $_setString(7, v);
  }

  @$pb.TagNumber(8)
  $core.bool hasName() => $_has(7);
  @$pb.TagNumber(8)
  void clearName() => clearField(8);
}

/// User Wallet part
class UserWalletKey extends $pb.GeneratedMessage {
  factory UserWalletKey({
    $core.List<$core.int>? id,
    $core.List<$core.int>? iv,
    $core.List<$core.int>? auth,
    $core.List<$core.int>? tag,
    $core.List<$core.int>? cipher,
  }) {
    final $result = create();
    if (id != null) {
      $result.id = id;
    }
    if (iv != null) {
      $result.iv = iv;
    }
    if (auth != null) {
      $result.auth = auth;
    }
    if (tag != null) {
      $result.tag = tag;
    }
    if (cipher != null) {
      $result.cipher = cipher;
    }
    return $result;
  }
  UserWalletKey._() : super();
  factory UserWalletKey.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory UserWalletKey.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'UserWalletKey',
      createEmptyInstance: create)
    ..a<$core.List<$core.int>>(1, _omitFieldNames ? '' : 'id', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'iv', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(3, _omitFieldNames ? '' : 'auth', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(4, _omitFieldNames ? '' : 'tag', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(5, _omitFieldNames ? '' : 'cipher', $pb.PbFieldType.OY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  UserWalletKey clone() => UserWalletKey()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  UserWalletKey copyWith(void Function(UserWalletKey) updates) =>
      super.copyWith((message) => updates(message as UserWalletKey))
          as UserWalletKey;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static UserWalletKey create() => UserWalletKey._();
  UserWalletKey createEmptyInstance() => create();
  static $pb.PbList<UserWalletKey> createRepeated() =>
      $pb.PbList<UserWalletKey>();
  @$core.pragma('dart2js:noInline')
  static UserWalletKey getDefault() => _defaultInstance ??=
      $pb.GeneratedMessage.$_defaultFor<UserWalletKey>(create);
  static UserWalletKey? _defaultInstance;

  @$pb.TagNumber(1)
  $core.List<$core.int> get id => $_getN(0);
  @$pb.TagNumber(1)
  set id($core.List<$core.int> v) {
    $_setBytes(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasId() => $_has(0);
  @$pb.TagNumber(1)
  void clearId() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get iv => $_getN(1);
  @$pb.TagNumber(2)
  set iv($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasIv() => $_has(1);
  @$pb.TagNumber(2)
  void clearIv() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<$core.int> get auth => $_getN(2);
  @$pb.TagNumber(3)
  set auth($core.List<$core.int> v) {
    $_setBytes(2, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasAuth() => $_has(2);
  @$pb.TagNumber(3)
  void clearAuth() => clearField(3);

  @$pb.TagNumber(4)
  $core.List<$core.int> get tag => $_getN(3);
  @$pb.TagNumber(4)
  set tag($core.List<$core.int> v) {
    $_setBytes(3, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasTag() => $_has(3);
  @$pb.TagNumber(4)
  void clearTag() => clearField(4);

  @$pb.TagNumber(5)
  $core.List<$core.int> get cipher => $_getN(4);
  @$pb.TagNumber(5)
  set cipher($core.List<$core.int> v) {
    $_setBytes(4, v);
  }

  @$pb.TagNumber(5)
  $core.bool hasCipher() => $_has(4);
  @$pb.TagNumber(5)
  void clearCipher() => clearField(5);
}

class UserWallet extends $pb.GeneratedMessage {
  factory UserWallet({
    $core.int? version,
    $core.List<$core.int>? ps,
    $core.Iterable<UserWalletKey>? keyslot,
    WalletKeys? keys,
    $core.String? name,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (ps != null) {
      $result.ps = ps;
    }
    if (keyslot != null) {
      $result.keyslot.addAll(keyslot);
    }
    if (keys != null) {
      $result.keys = keys;
    }
    if (name != null) {
      $result.name = name;
    }
    return $result;
  }
  UserWallet._() : super();
  factory UserWallet.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory UserWallet.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'UserWallet',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'ps', $pb.PbFieldType.OY)
    ..pc<UserWalletKey>(3, _omitFieldNames ? '' : 'keyslot', $pb.PbFieldType.PM,
        subBuilder: UserWalletKey.create)
    ..aOM<WalletKeys>(4, _omitFieldNames ? '' : 'keys', subBuilder: WalletKeys.create)
    ..aOS(5, _omitFieldNames ? '' : 'name')
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  UserWallet clone() => UserWallet()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  UserWallet copyWith(void Function(UserWallet) updates) =>
      super.copyWith((message) => updates(message as UserWallet)) as UserWallet;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static UserWallet create() => UserWallet._();
  UserWallet createEmptyInstance() => create();
  static $pb.PbList<UserWallet> createRepeated() => $pb.PbList<UserWallet>();
  @$core.pragma('dart2js:noInline')
  static UserWallet getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<UserWallet>(create);
  static UserWallet? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get ps => $_getN(1);
  @$pb.TagNumber(2)
  set ps($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasPs() => $_has(1);
  @$pb.TagNumber(2)
  void clearPs() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<UserWalletKey> get keyslot => $_getList(2);

  @$pb.TagNumber(4)
  WalletKeys get keys => $_getN(3);
  @$pb.TagNumber(4)
  set keys(WalletKeys v) {
    setField(4, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasKeys() => $_has(3);
  @$pb.TagNumber(4)
  void clearKeys() => clearField(4);
  @$pb.TagNumber(4)
  WalletKeys ensureKeys() => $_ensure(3);

  @$pb.TagNumber(5)
  $core.String get name => $_getSZ(4);
  @$pb.TagNumber(5)
  set name($core.String v) {
    $_setString(4, v);
  }

  @$pb.TagNumber(5)
  $core.bool hasName() => $_has(4);
  @$pb.TagNumber(5)
  void clearName() => clearField(5);
}

/// Crypto Capsule
class Capsule extends $pb.GeneratedMessage {
  factory Capsule({
    $core.int? version,
    $core.List<$core.int>? salt,
    HybridKey? emitter,
    HybridKey? receiver,
    $core.Iterable<$core.List<$core.int>>? ciphertext,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (salt != null) {
      $result.salt = salt;
    }
    if (emitter != null) {
      $result.emitter = emitter;
    }
    if (receiver != null) {
      $result.receiver = receiver;
    }
    if (ciphertext != null) {
      $result.ciphertext.addAll(ciphertext);
    }
    return $result;
  }
  Capsule._() : super();
  factory Capsule.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory Capsule.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'Capsule',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'salt', $pb.PbFieldType.OY)
    ..aOM<HybridKey>(3, _omitFieldNames ? '' : 'emitter', subBuilder: HybridKey.create)
    ..aOM<HybridKey>(4, _omitFieldNames ? '' : 'receiver', subBuilder: HybridKey.create)
    ..p<$core.List<$core.int>>(5, _omitFieldNames ? '' : 'ciphertext', $pb.PbFieldType.PY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  Capsule clone() => Capsule()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  Capsule copyWith(void Function(Capsule) updates) =>
      super.copyWith((message) => updates(message as Capsule)) as Capsule;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static Capsule create() => Capsule._();
  Capsule createEmptyInstance() => create();
  static $pb.PbList<Capsule> createRepeated() => $pb.PbList<Capsule>();
  @$core.pragma('dart2js:noInline')
  static Capsule getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<Capsule>(create);
  static Capsule? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get salt => $_getN(1);
  @$pb.TagNumber(2)
  set salt($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasSalt() => $_has(1);
  @$pb.TagNumber(2)
  void clearSalt() => clearField(2);

  @$pb.TagNumber(3)
  HybridKey get emitter => $_getN(2);
  @$pb.TagNumber(3)
  set emitter(HybridKey v) {
    setField(3, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasEmitter() => $_has(2);
  @$pb.TagNumber(3)
  void clearEmitter() => clearField(3);
  @$pb.TagNumber(3)
  HybridKey ensureEmitter() => $_ensure(2);

  @$pb.TagNumber(4)
  HybridKey get receiver => $_getN(3);
  @$pb.TagNumber(4)
  set receiver(HybridKey v) {
    setField(4, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasReceiver() => $_has(3);
  @$pb.TagNumber(4)
  void clearReceiver() => clearField(4);
  @$pb.TagNumber(4)
  HybridKey ensureReceiver() => $_ensure(3);

  @$pb.TagNumber(5)
  $core.List<$core.List<$core.int>> get ciphertext => $_getList(4);
}

/// Secret keyslot management
class Slot extends $pb.GeneratedMessage {
  factory Slot({
    $core.int? type,
    $core.List<$core.int>? id,
    $core.List<$core.int>? iv,
    $core.List<$core.int>? auth,
    $core.List<$core.int>? tag,
    $core.List<$core.int>? capsule,
    $core.List<$core.int>? cipher,
    $core.List<$core.int>? ephemeral,
  }) {
    final $result = create();
    if (type != null) {
      $result.type = type;
    }
    if (id != null) {
      $result.id = id;
    }
    if (iv != null) {
      $result.iv = iv;
    }
    if (auth != null) {
      $result.auth = auth;
    }
    if (tag != null) {
      $result.tag = tag;
    }
    if (capsule != null) {
      $result.capsule = capsule;
    }
    if (cipher != null) {
      $result.cipher = cipher;
    }
    if (ephemeral != null) {
      $result.ephemeral = ephemeral;
    }
    return $result;
  }
  Slot._() : super();
  factory Slot.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory Slot.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'Slot',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'type', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'id', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(3, _omitFieldNames ? '' : 'iv', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(4, _omitFieldNames ? '' : 'auth', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(5, _omitFieldNames ? '' : 'tag', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(6, _omitFieldNames ? '' : 'capsule', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(7, _omitFieldNames ? '' : 'cipher', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(8, _omitFieldNames ? '' : 'ephemeral', $pb.PbFieldType.OY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  Slot clone() => Slot()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  Slot copyWith(void Function(Slot) updates) =>
      super.copyWith((message) => updates(message as Slot)) as Slot;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static Slot create() => Slot._();
  Slot createEmptyInstance() => create();
  static $pb.PbList<Slot> createRepeated() => $pb.PbList<Slot>();
  @$core.pragma('dart2js:noInline')
  static Slot getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<Slot>(create);
  static Slot? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get type => $_getIZ(0);
  @$pb.TagNumber(1)
  set type($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasType() => $_has(0);
  @$pb.TagNumber(1)
  void clearType() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get id => $_getN(1);
  @$pb.TagNumber(2)
  set id($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasId() => $_has(1);
  @$pb.TagNumber(2)
  void clearId() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<$core.int> get iv => $_getN(2);
  @$pb.TagNumber(3)
  set iv($core.List<$core.int> v) {
    $_setBytes(2, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasIv() => $_has(2);
  @$pb.TagNumber(3)
  void clearIv() => clearField(3);

  @$pb.TagNumber(4)
  $core.List<$core.int> get auth => $_getN(3);
  @$pb.TagNumber(4)
  set auth($core.List<$core.int> v) {
    $_setBytes(3, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasAuth() => $_has(3);
  @$pb.TagNumber(4)
  void clearAuth() => clearField(4);

  @$pb.TagNumber(5)
  $core.List<$core.int> get tag => $_getN(4);
  @$pb.TagNumber(5)
  set tag($core.List<$core.int> v) {
    $_setBytes(4, v);
  }

  @$pb.TagNumber(5)
  $core.bool hasTag() => $_has(4);
  @$pb.TagNumber(5)
  void clearTag() => clearField(5);

  @$pb.TagNumber(6)
  $core.List<$core.int> get capsule => $_getN(5);
  @$pb.TagNumber(6)
  set capsule($core.List<$core.int> v) {
    $_setBytes(5, v);
  }

  @$pb.TagNumber(6)
  $core.bool hasCapsule() => $_has(5);
  @$pb.TagNumber(6)
  void clearCapsule() => clearField(6);

  @$pb.TagNumber(7)
  $core.List<$core.int> get cipher => $_getN(6);
  @$pb.TagNumber(7)
  set cipher($core.List<$core.int> v) {
    $_setBytes(6, v);
  }

  @$pb.TagNumber(7)
  $core.bool hasCipher() => $_has(6);
  @$pb.TagNumber(7)
  void clearCipher() => clearField(7);

  @$pb.TagNumber(8)
  $core.List<$core.int> get ephemeral => $_getN(7);
  @$pb.TagNumber(8)
  set ephemeral($core.List<$core.int> v) {
    $_setBytes(7, v);
  }

  @$pb.TagNumber(8)
  $core.bool hasEphemeral() => $_has(7);
  @$pb.TagNumber(8)
  void clearEphemeral() => clearField(8);
}

class Keyslot extends $pb.GeneratedMessage {
  factory Keyslot({
    $core.int? version,
    $core.List<$core.int>? id,
    $core.Iterable<Slot>? slots,
    $core.Iterable<HybridKey>? shadows,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (id != null) {
      $result.id = id;
    }
    if (slots != null) {
      $result.slots.addAll(slots);
    }
    if (shadows != null) {
      $result.shadows.addAll(shadows);
    }
    return $result;
  }
  Keyslot._() : super();
  factory Keyslot.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory Keyslot.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'Keyslot',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'id', $pb.PbFieldType.OY)
    ..pc<Slot>(3, _omitFieldNames ? '' : 'slots', $pb.PbFieldType.PM,
        subBuilder: Slot.create)
    ..pc<HybridKey>(4, _omitFieldNames ? '' : 'shadows', $pb.PbFieldType.PM,
        subBuilder: HybridKey.create)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  Keyslot clone() => Keyslot()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  Keyslot copyWith(void Function(Keyslot) updates) =>
      super.copyWith((message) => updates(message as Keyslot)) as Keyslot;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static Keyslot create() => Keyslot._();
  Keyslot createEmptyInstance() => create();
  static $pb.PbList<Keyslot> createRepeated() => $pb.PbList<Keyslot>();
  @$core.pragma('dart2js:noInline')
  static Keyslot getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<Keyslot>(create);
  static Keyslot? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get id => $_getN(1);
  @$pb.TagNumber(2)
  set id($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasId() => $_has(1);
  @$pb.TagNumber(2)
  void clearId() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<Slot> get slots => $_getList(2);

  @$pb.TagNumber(4)
  $core.List<HybridKey> get shadows => $_getList(3);
}

/// Single cipher block
class Block extends $pb.GeneratedMessage {
  factory Block({
    $core.int? version,
    $core.List<$core.int>? iv,
    $core.List<$core.int>? auth,
    $core.List<$core.int>? tag,
    $core.List<$core.int>? capsule,
    $core.List<$core.int>? cipher,
    $core.List<$core.int>? checksum,
    $core.List<$core.int>? signature,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (iv != null) {
      $result.iv = iv;
    }
    if (auth != null) {
      $result.auth = auth;
    }
    if (tag != null) {
      $result.tag = tag;
    }
    if (capsule != null) {
      $result.capsule = capsule;
    }
    if (cipher != null) {
      $result.cipher = cipher;
    }
    if (checksum != null) {
      $result.checksum = checksum;
    }
    if (signature != null) {
      $result.signature = signature;
    }
    return $result;
  }
  Block._() : super();
  factory Block.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory Block.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'Block',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'iv', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(3, _omitFieldNames ? '' : 'auth', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(4, _omitFieldNames ? '' : 'tag', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(5, _omitFieldNames ? '' : 'capsule', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(6, _omitFieldNames ? '' : 'cipher', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(7, _omitFieldNames ? '' : 'checksum', $pb.PbFieldType.OY)
    ..a<$core.List<$core.int>>(8, _omitFieldNames ? '' : 'signature', $pb.PbFieldType.OY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  Block clone() => Block()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  Block copyWith(void Function(Block) updates) =>
      super.copyWith((message) => updates(message as Block)) as Block;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static Block create() => Block._();
  Block createEmptyInstance() => create();
  static $pb.PbList<Block> createRepeated() => $pb.PbList<Block>();
  @$core.pragma('dart2js:noInline')
  static Block getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<Block>(create);
  static Block? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get iv => $_getN(1);
  @$pb.TagNumber(2)
  set iv($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasIv() => $_has(1);
  @$pb.TagNumber(2)
  void clearIv() => clearField(2);

  @$pb.TagNumber(3)
  $core.List<$core.int> get auth => $_getN(2);
  @$pb.TagNumber(3)
  set auth($core.List<$core.int> v) {
    $_setBytes(2, v);
  }

  @$pb.TagNumber(3)
  $core.bool hasAuth() => $_has(2);
  @$pb.TagNumber(3)
  void clearAuth() => clearField(3);

  @$pb.TagNumber(4)
  $core.List<$core.int> get tag => $_getN(3);
  @$pb.TagNumber(4)
  set tag($core.List<$core.int> v) {
    $_setBytes(3, v);
  }

  @$pb.TagNumber(4)
  $core.bool hasTag() => $_has(3);
  @$pb.TagNumber(4)
  void clearTag() => clearField(4);

  @$pb.TagNumber(5)
  $core.List<$core.int> get capsule => $_getN(4);
  @$pb.TagNumber(5)
  set capsule($core.List<$core.int> v) {
    $_setBytes(4, v);
  }

  @$pb.TagNumber(5)
  $core.bool hasCapsule() => $_has(4);
  @$pb.TagNumber(5)
  void clearCapsule() => clearField(5);

  @$pb.TagNumber(6)
  $core.List<$core.int> get cipher => $_getN(5);
  @$pb.TagNumber(6)
  set cipher($core.List<$core.int> v) {
    $_setBytes(5, v);
  }

  @$pb.TagNumber(6)
  $core.bool hasCipher() => $_has(5);
  @$pb.TagNumber(6)
  void clearCipher() => clearField(6);

  @$pb.TagNumber(7)
  $core.List<$core.int> get checksum => $_getN(6);
  @$pb.TagNumber(7)
  set checksum($core.List<$core.int> v) {
    $_setBytes(6, v);
  }

  @$pb.TagNumber(7)
  $core.bool hasChecksum() => $_has(6);
  @$pb.TagNumber(7)
  void clearChecksum() => clearField(7);

  @$pb.TagNumber(8)
  $core.List<$core.int> get signature => $_getN(7);
  @$pb.TagNumber(8)
  set signature($core.List<$core.int> v) {
    $_setBytes(7, v);
  }

  @$pb.TagNumber(8)
  $core.bool hasSignature() => $_has(7);
  @$pb.TagNumber(8)
  void clearSignature() => clearField(8);
}

/// PIN
class Pin extends $pb.GeneratedMessage {
  factory Pin({
    $core.int? version,
    $core.List<$core.int>? public_2,
  }) {
    final $result = create();
    if (version != null) {
      $result.version = version;
    }
    if (public_2 != null) {
      $result.public_2 = public_2;
    }
    return $result;
  }
  Pin._() : super();
  factory Pin.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory Pin.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'Pin',
      createEmptyInstance: create)
    ..a<$core.int>(1, _omitFieldNames ? '' : 'version', $pb.PbFieldType.O3)
    ..a<$core.List<$core.int>>(2, _omitFieldNames ? '' : 'public', $pb.PbFieldType.OY)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  Pin clone() => Pin()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  Pin copyWith(void Function(Pin) updates) =>
      super.copyWith((message) => updates(message as Pin)) as Pin;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static Pin create() => Pin._();
  Pin createEmptyInstance() => create();
  static $pb.PbList<Pin> createRepeated() => $pb.PbList<Pin>();
  @$core.pragma('dart2js:noInline')
  static Pin getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<Pin>(create);
  static Pin? _defaultInstance;

  @$pb.TagNumber(1)
  $core.int get version => $_getIZ(0);
  @$pb.TagNumber(1)
  set version($core.int v) {
    $_setSignedInt32(0, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasVersion() => $_has(0);
  @$pb.TagNumber(1)
  void clearVersion() => clearField(1);

  @$pb.TagNumber(2)
  $core.List<$core.int> get public_2 => $_getN(1);
  @$pb.TagNumber(2)
  set public_2($core.List<$core.int> v) {
    $_setBytes(1, v);
  }

  @$pb.TagNumber(2)
  $core.bool hasPublic_2() => $_has(1);
  @$pb.TagNumber(2)
  void clearPublic_2() => clearField(2);
}

enum Message_Message {
  walletKeyPublic,
  walletKeySecret,
  machineWallet,
  userWallet,
  hybridKey,
  hybridKeySecret,
  hybridSign,
  capsule,
  keyslot,
  block,
  pin,
  notSet
}

/// Message grouping
class Message extends $pb.GeneratedMessage {
  factory Message({
    MessageType? type,
    WalletKeyPublic? walletKeyPublic,
    WalletKeySecret? walletKeySecret,
    MachineWallet? machineWallet,
    UserWallet? userWallet,
    HybridKey? hybridKey,
    HybridKeySecret? hybridKeySecret,
    HybridSign? hybridSign,
    Capsule? capsule,
    Keyslot? keyslot,
    Block? block,
    Pin? pin,
  }) {
    final $result = create();
    if (type != null) {
      $result.type = type;
    }
    if (walletKeyPublic != null) {
      $result.walletKeyPublic = walletKeyPublic;
    }
    if (walletKeySecret != null) {
      $result.walletKeySecret = walletKeySecret;
    }
    if (machineWallet != null) {
      $result.machineWallet = machineWallet;
    }
    if (userWallet != null) {
      $result.userWallet = userWallet;
    }
    if (hybridKey != null) {
      $result.hybridKey = hybridKey;
    }
    if (hybridKeySecret != null) {
      $result.hybridKeySecret = hybridKeySecret;
    }
    if (hybridSign != null) {
      $result.hybridSign = hybridSign;
    }
    if (capsule != null) {
      $result.capsule = capsule;
    }
    if (keyslot != null) {
      $result.keyslot = keyslot;
    }
    if (block != null) {
      $result.block = block;
    }
    if (pin != null) {
      $result.pin = pin;
    }
    return $result;
  }
  Message._() : super();
  factory Message.fromBuffer($core.List<$core.int> i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromBuffer(i, r);
  factory Message.fromJson($core.String i,
          [$pb.ExtensionRegistry r = $pb.ExtensionRegistry.EMPTY]) =>
      create()..mergeFromJson(i, r);

  static const $core.Map<$core.int, Message_Message> _Message_MessageByTag = {
    11: Message_Message.walletKeyPublic,
    12: Message_Message.walletKeySecret,
    13: Message_Message.machineWallet,
    14: Message_Message.userWallet,
    15: Message_Message.hybridKey,
    16: Message_Message.hybridKeySecret,
    17: Message_Message.hybridSign,
    18: Message_Message.capsule,
    19: Message_Message.keyslot,
    20: Message_Message.block,
    23: Message_Message.pin,
    0: Message_Message.notSet
  };
  static final $pb.BuilderInfo _i = $pb.BuilderInfo(
      _omitMessageNames ? '' : 'Message',
      createEmptyInstance: create)
    ..oo(0, [11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 23])
    ..e<MessageType>(1, _omitFieldNames ? '' : 'type', $pb.PbFieldType.OE,
        defaultOrMaker: MessageType.UNKNOWN,
        valueOf: MessageType.valueOf,
        enumValues: MessageType.values)
    ..aOM<WalletKeyPublic>(11, _omitFieldNames ? '' : 'WalletKeyPublic',
        protoName: 'WalletKeyPublic', subBuilder: WalletKeyPublic.create)
    ..aOM<WalletKeySecret>(12, _omitFieldNames ? '' : 'WalletKeySecret',
        protoName: 'WalletKeySecret', subBuilder: WalletKeySecret.create)
    ..aOM<MachineWallet>(13, _omitFieldNames ? '' : 'machineWallet',
        subBuilder: MachineWallet.create)
    ..aOM<UserWallet>(14, _omitFieldNames ? '' : 'userWallet',
        subBuilder: UserWallet.create)
    ..aOM<HybridKey>(15, _omitFieldNames ? '' : 'hybridKey',
        subBuilder: HybridKey.create)
    ..aOM<HybridKeySecret>(16, _omitFieldNames ? '' : 'hybridKeySecret',
        subBuilder: HybridKeySecret.create)
    ..aOM<HybridSign>(17, _omitFieldNames ? '' : 'hybridSign',
        subBuilder: HybridSign.create)
    ..aOM<Capsule>(18, _omitFieldNames ? '' : 'capsule',
        subBuilder: Capsule.create)
    ..aOM<Keyslot>(19, _omitFieldNames ? '' : 'keyslot',
        subBuilder: Keyslot.create)
    ..aOM<Block>(20, _omitFieldNames ? '' : 'block', subBuilder: Block.create)
    ..aOM<Pin>(23, _omitFieldNames ? '' : 'pin', subBuilder: Pin.create)
    ..hasRequiredFields = false;

  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.deepCopy] instead. '
      'Will be removed in next major version')
  Message clone() => Message()..mergeFromMessage(this);
  @$core.Deprecated('Using this can add significant overhead to your binary. '
      'Use [GeneratedMessageGenericExtensions.rebuild] instead. '
      'Will be removed in next major version')
  Message copyWith(void Function(Message) updates) =>
      super.copyWith((message) => updates(message as Message)) as Message;

  $pb.BuilderInfo get info_ => _i;

  @$core.pragma('dart2js:noInline')
  static Message create() => Message._();
  Message createEmptyInstance() => create();
  static $pb.PbList<Message> createRepeated() => $pb.PbList<Message>();
  @$core.pragma('dart2js:noInline')
  static Message getDefault() =>
      _defaultInstance ??= $pb.GeneratedMessage.$_defaultFor<Message>(create);
  static Message? _defaultInstance;

  Message_Message whichMessage() => _Message_MessageByTag[$_whichOneof(0)]!;
  void clearMessage() => clearField($_whichOneof(0));

  @$pb.TagNumber(1)
  MessageType get type => $_getN(0);
  @$pb.TagNumber(1)
  set type(MessageType v) {
    setField(1, v);
  }

  @$pb.TagNumber(1)
  $core.bool hasType() => $_has(0);
  @$pb.TagNumber(1)
  void clearType() => clearField(1);

  @$pb.TagNumber(11)
  WalletKeyPublic get walletKeyPublic => $_getN(1);
  @$pb.TagNumber(11)
  set walletKeyPublic(WalletKeyPublic v) {
    setField(11, v);
  }

  @$pb.TagNumber(11)
  $core.bool hasWalletKeyPublic() => $_has(1);
  @$pb.TagNumber(11)
  void clearWalletKeyPublic() => clearField(11);
  @$pb.TagNumber(11)
  WalletKeyPublic ensureWalletKeyPublic() => $_ensure(1);

  @$pb.TagNumber(12)
  WalletKeySecret get walletKeySecret => $_getN(2);
  @$pb.TagNumber(12)
  set walletKeySecret(WalletKeySecret v) {
    setField(12, v);
  }

  @$pb.TagNumber(12)
  $core.bool hasWalletKeySecret() => $_has(2);
  @$pb.TagNumber(12)
  void clearWalletKeySecret() => clearField(12);
  @$pb.TagNumber(12)
  WalletKeySecret ensureWalletKeySecret() => $_ensure(2);

  @$pb.TagNumber(13)
  MachineWallet get machineWallet => $_getN(3);
  @$pb.TagNumber(13)
  set machineWallet(MachineWallet v) {
    setField(13, v);
  }

  @$pb.TagNumber(13)
  $core.bool hasMachineWallet() => $_has(3);
  @$pb.TagNumber(13)
  void clearMachineWallet() => clearField(13);
  @$pb.TagNumber(13)
  MachineWallet ensureMachineWallet() => $_ensure(3);

  @$pb.TagNumber(14)
  UserWallet get userWallet => $_getN(4);
  @$pb.TagNumber(14)
  set userWallet(UserWallet v) {
    setField(14, v);
  }

  @$pb.TagNumber(14)
  $core.bool hasUserWallet() => $_has(4);
  @$pb.TagNumber(14)
  void clearUserWallet() => clearField(14);
  @$pb.TagNumber(14)
  UserWallet ensureUserWallet() => $_ensure(4);

  @$pb.TagNumber(15)
  HybridKey get hybridKey => $_getN(5);
  @$pb.TagNumber(15)
  set hybridKey(HybridKey v) {
    setField(15, v);
  }

  @$pb.TagNumber(15)
  $core.bool hasHybridKey() => $_has(5);
  @$pb.TagNumber(15)
  void clearHybridKey() => clearField(15);
  @$pb.TagNumber(15)
  HybridKey ensureHybridKey() => $_ensure(5);

  @$pb.TagNumber(16)
  HybridKeySecret get hybridKeySecret => $_getN(6);
  @$pb.TagNumber(16)
  set hybridKeySecret(HybridKeySecret v) {
    setField(16, v);
  }

  @$pb.TagNumber(16)
  $core.bool hasHybridKeySecret() => $_has(6);
  @$pb.TagNumber(16)
  void clearHybridKeySecret() => clearField(16);
  @$pb.TagNumber(16)
  HybridKeySecret ensureHybridKeySecret() => $_ensure(6);

  @$pb.TagNumber(17)
  HybridSign get hybridSign => $_getN(7);
  @$pb.TagNumber(17)
  set hybridSign(HybridSign v) {
    setField(17, v);
  }

  @$pb.TagNumber(17)
  $core.bool hasHybridSign() => $_has(7);
  @$pb.TagNumber(17)
  void clearHybridSign() => clearField(17);
  @$pb.TagNumber(17)
  HybridSign ensureHybridSign() => $_ensure(7);

  @$pb.TagNumber(18)
  Capsule get capsule => $_getN(8);
  @$pb.TagNumber(18)
  set capsule(Capsule v) {
    setField(18, v);
  }

  @$pb.TagNumber(18)
  $core.bool hasCapsule() => $_has(8);
  @$pb.TagNumber(18)
  void clearCapsule() => clearField(18);
  @$pb.TagNumber(18)
  Capsule ensureCapsule() => $_ensure(8);

  @$pb.TagNumber(19)
  Keyslot get keyslot => $_getN(9);
  @$pb.TagNumber(19)
  set keyslot(Keyslot v) {
    setField(19, v);
  }

  @$pb.TagNumber(19)
  $core.bool hasKeyslot() => $_has(9);
  @$pb.TagNumber(19)
  void clearKeyslot() => clearField(19);
  @$pb.TagNumber(19)
  Keyslot ensureKeyslot() => $_ensure(9);

  @$pb.TagNumber(20)
  Block get block => $_getN(10);
  @$pb.TagNumber(20)
  set block(Block v) {
    setField(20, v);
  }

  @$pb.TagNumber(20)
  $core.bool hasBlock() => $_has(10);
  @$pb.TagNumber(20)
  void clearBlock() => clearField(20);
  @$pb.TagNumber(20)
  Block ensureBlock() => $_ensure(10);

  @$pb.TagNumber(23)
  Pin get pin => $_getN(11);
  @$pb.TagNumber(23)
  set pin(Pin v) {
    setField(23, v);
  }

  @$pb.TagNumber(23)
  $core.bool hasPin() => $_has(11);
  @$pb.TagNumber(23)
  void clearPin() => clearField(23);
  @$pb.TagNumber(23)
  Pin ensurePin() => $_ensure(11);
}

const _omitFieldNames = $core.bool.fromEnvironment('protobuf.omit_field_names');
const _omitMessageNames = $core.bool.fromEnvironment('protobuf.omit_message_names');
