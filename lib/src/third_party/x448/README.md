# X448 (vendored)

`backend_pure.dart` and `utils.dart` from
[x448_dart](https://pub.dev/packages/x448_dart) 0.2.0, unchanged, under its
MIT licence (LICENSE): RFC 7748 X448 in pure Dart.

Vendored rather than depended on: x448_dart is a Flutter FFI plugin (native
code for Android, iOS, desktop), and as a dependency of this pure-Dart
library it made the Android build of apps using it fail. Its own fallback
is this pure backend.

`test/curve448_rfc_test.dart` checks the RFC 7748 vectors (sections 5.2 and
6.2, and 1000 iterations), and `test/curve448_interop_test.dart` checks against
`@noble/curves`.

BigInt arithmetic is not constant-time. It runs on secret data whenever a key
of version 10 to 13 is derived, and at each X448 agreement such a key makes (a
Block to or from it, such as a service's K10). `Keys.unlockList` derives every
key a wallet lists, so the derivation runs at each unlock of a wallet Kipmi ID
made (it lists version 12 world keys).
