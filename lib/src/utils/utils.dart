import 'dart:convert';
import 'dart:typed_data';

/// Converts various input types to Uint8List. A string becomes its UTF-8
/// bytes, as `Buffer.from(string)` does in the JS library.
Uint8List toBytes(dynamic input) {
  if (input == null) {
    return Uint8List(0);
  }
  if (input is Uint8List) {
    return input;
  }
  if (input is List<int>) {
    return Uint8List.fromList(input);
  }
  if (input is String) {
    return Uint8List.fromList(utf8.encode(input));
  }
  throw ArgumentError('Cannot convert ${input.runtimeType} to Uint8List');
}

/// Converts Uint8List to hex string
String bytesToHex(Uint8List bytes) {
  return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

/// Converts hex string to Uint8List
Uint8List hexToBytes(String hex) {
  if (hex.length % 2 != 0) {
    throw ArgumentError('Hex string must have even length');
  }
  final result = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < result.length; i++) {
    result[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return result;
}

/// Concatenates multiple Uint8List into one
Uint8List concatBytes(List<Uint8List> arrays) {
  final totalLength = arrays.fold<int>(0, (sum, arr) => sum + arr.length);
  final result = Uint8List(totalLength);
  var offset = 0;
  for (final arr in arrays) {
    result.setRange(offset, offset + arr.length, arr);
    offset += arr.length;
  }
  return result;
}

/// Compares two Uint8List for equality
bool bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Securely zeros out a Uint8List
void secureZero(Uint8List data) {
  for (var i = 0; i < data.length; i++) {
    data[i] = 0;
  }
}
