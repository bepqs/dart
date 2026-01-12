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

import 'package:protobuf/protobuf.dart' as $pb;

/// Message grouping
class MessageType extends $pb.ProtobufEnum {
  static const MessageType UNKNOWN = MessageType._(0, _omitEnumNames ? '' : 'UNKNOWN');
  static const MessageType KEY_PUBLIC = MessageType._(1, _omitEnumNames ? '' : 'KEY_PUBLIC');
  static const MessageType KEY_SECRET = MessageType._(2, _omitEnumNames ? '' : 'KEY_SECRET');
  static const MessageType MACHINE_WALLET = MessageType._(3, _omitEnumNames ? '' : 'MACHINE_WALLET');
  static const MessageType USER_WALLET = MessageType._(4, _omitEnumNames ? '' : 'USER_WALLET');
  static const MessageType HYBRID_KEY = MessageType._(5, _omitEnumNames ? '' : 'HYBRID_KEY');
  static const MessageType HYBRID_KEY_SECRET = MessageType._(7, _omitEnumNames ? '' : 'HYBRID_KEY_SECRET');
  static const MessageType HYBRID_SIGN = MessageType._(8, _omitEnumNames ? '' : 'HYBRID_SIGN');
  static const MessageType CAPSULE = MessageType._(9, _omitEnumNames ? '' : 'CAPSULE');
  static const MessageType KEYSLOT = MessageType._(10, _omitEnumNames ? '' : 'KEYSLOT');
  static const MessageType BLOCK = MessageType._(11, _omitEnumNames ? '' : 'BLOCK');
  static const MessageType FILE_HEADER = MessageType._(12, _omitEnumNames ? '' : 'FILE_HEADER');
  static const MessageType FILE_FOOTER = MessageType._(13, _omitEnumNames ? '' : 'FILE_FOOTER');
  static const MessageType PIN = MessageType._(14, _omitEnumNames ? '' : 'PIN');

  static const $core.List<MessageType> values = <MessageType>[
    UNKNOWN,
    KEY_PUBLIC,
    KEY_SECRET,
    MACHINE_WALLET,
    USER_WALLET,
    HYBRID_KEY,
    HYBRID_KEY_SECRET,
    HYBRID_SIGN,
    CAPSULE,
    KEYSLOT,
    BLOCK,
    FILE_HEADER,
    FILE_FOOTER,
    PIN,
  ];

  static final $core.Map<$core.int, MessageType> _byValue = $pb.ProtobufEnum.initByValue(values);
  static MessageType? valueOf($core.int value) => _byValue[value];

  const MessageType._($core.int v, $core.String n) : super(v, n);
}

const _omitEnumNames = $core.bool.fromEnvironment('protobuf.omit_enum_names');
