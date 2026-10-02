import 'dart:typed_data';

/// Flutter has no `dart:cli`, so Argon2 stays unavailable in the app.
Future<Uint8List> argon2id(Uint8List password, Uint8List salt) {
  throw UnsupportedError('Argon2id is not available on this platform');
}
