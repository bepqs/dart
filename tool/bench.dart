import 'dart:typed_data';

import 'package:bepqs/src/pqc/ml_dsa.dart';
import 'package:bepqs/src/pqc/ml_kem.dart';

Future<void> main() async {
  const n = 5;
  final kemSeed = Uint8List(64);
  for (var i = 0; i < kemSeed.length; i++) {
    kemSeed[i] = i;
  }
  final dsaSeed = Uint8List(32);
  for (var i = 0; i < dsaSeed.length; i++) {
    dsaSeed[i] = i + 1;
  }
  final msg = Uint8List.fromList('bench-message'.codeUnits);
  final m = Uint8List(32);
  for (var i = 0; i < m.length; i++) {
    m[i] = 0xa5;
  }

  final kemWatch = Stopwatch()..start();
  late MlKem768KeyPair kem;
  for (var i = 0; i < n; i++) {
    kem = MlKem768.keygen(kemSeed);
  }
  kemWatch.stop();

  final encWatch = Stopwatch()..start();
  late MlKemEncapResult enc;
  for (var i = 0; i < n; i++) {
    enc = MlKem768.encapsulate(kem.publicKey, m);
  }
  encWatch.stop();

  final decWatch = Stopwatch()..start();
  for (var i = 0; i < n; i++) {
    MlKem768.decapsulate(enc.cipherText, kem.secretKey);
  }
  decWatch.stop();

  final dsaWatch = Stopwatch()..start();
  late MlDsa65KeyPair dsa;
  for (var i = 0; i < n; i++) {
    dsa = MlDsa65.keygen(dsaSeed);
  }
  dsaWatch.stop();

  final signWatch = Stopwatch()..start();
  late Uint8List sig;
  for (var i = 0; i < n; i++) {
    sig = MlDsa65.sign(msg, dsa.secretKey);
  }
  signWatch.stop();

  final verWatch = Stopwatch()..start();
  for (var i = 0; i < n; i++) {
    if (!MlDsa65.verify(msg, sig, dsa.publicKey)) {
      throw StateError('verify failed');
    }
  }
  verWatch.stop();

  String ms(Stopwatch w) => (w.elapsedMicroseconds / n / 1000).toStringAsFixed(2);
  print('iterations $n');
  print('ML-KEM-768 keygen ${ms(kemWatch)} ms');
  print('ML-KEM-768 encap ${ms(encWatch)} ms');
  print('ML-KEM-768 decap ${ms(decWatch)} ms');
  print('ML-DSA-65 keygen ${ms(dsaWatch)} ms');
  print('ML-DSA-65 sign ${ms(signWatch)} ms');
  print('ML-DSA-65 verify ${ms(verWatch)} ms');
}
