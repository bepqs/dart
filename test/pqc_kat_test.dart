import 'dart:typed_data';

import 'package:bepqs/src/pqc/ml_dsa.dart';
import 'package:bepqs/src/pqc/ml_kem.dart';
import 'package:bepqs/src/pqc/sha3.dart';
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('SHA3 and SHAKE match FIPS 202 empty-message vectors', () {
    expect(
      _hexOf(sha3_256(Uint8List(0))),
      'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
    );
    expect(
      _hexOf(sha3_512(Uint8List(0))),
      'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6'
          '15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
    );
    expect(
      _hexOf(shake256(Uint8List(0), 32)),
      '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f',
    );
    final whole = shake256(Uint8List.fromList([1, 2, 3, 4]), 64);
    final xof = ShakeXof(Uint8List.fromList([1, 2, 3, 4]), 256, 16);
    final pull = xof.get(0, 0);
    // get() appends two domain bytes, so this only checks that successive
    // squeezes concatenate. The empty SHAKE256 vector above checks the sponge.
    final chunks = Uint8List(64);
    // Independent stream: SHAKE256(prefix) squeezed 16 bytes at a time.
    final prefix = Uint8List.fromList([1, 2, 3, 4, 0, 0]);
    final once = shake256(prefix, 64);
    final digestPull = ShakeXof(Uint8List.fromList([1, 2, 3, 4]), 256, 16).get(0, 0);
    for (var i = 0; i < 4; i++) {
      chunks.setAll(i * 16, digestPull());
    }
    expect(chunks, once);
    expect(whole, isNot(equals(once)));
  });

  test('ML-KEM-768 keygen and encap match noble ml_kem768', () {
    const d = 'E582B7D75E6C80B05AE392A1FC9F7153B12390FD99930368CC67A768BAEBC8A0';
    const z = '1CDACB8740C0B87C4A379575F187B367CBFA3B300BF591B109F79816E9CBE8F0';
    final seed = Uint8List(64)
      ..setAll(0, _hex(d))
      ..setAll(32, _hex(z));
    final kp = MlKem768.keygen(seed);
    expect(kp.publicKey.length, MlKem768.publicKeySize);
    expect(kp.secretKey.length, MlKem768.secretKeySize);
    // Prefix locked against @noble/post-quantum 0.2.1 (bepqs 1.3.2).
    expect(
      _hexOf(Uint8List.sublistView(kp.publicKey, 0, 16)),
      '28c793778741b80b02b4339f2aa43472',
    );
    final m = _hex('4E77596168711E913965D8175AC3BD76AAB08B7F9385A02AE883CF6C6E17DD81');
    final enc = MlKem768.encapsulate(kp.publicKey, m);
    expect(
      _hexOf(Uint8List.sublistView(enc.cipherText, 0, 16)),
      'b12a9e71a5767bac79fcc8669e6744e2',
    );
    expect(
      _hexOf(enc.sharedSecret),
      'b3847ad7d335b45d334820baea8190418e60abe99e7ac38deadc003a71fdce7a',
    );
    expect(MlKem768.decapsulate(enc.cipherText, kp.secretKey), enc.sharedSecret);
  });

  test('ML-DSA-65 keygen and deterministic sign match noble ml_dsa65', () {
    final seed = _hex('A991FD42B071D49C48AE3E75C647459E0DAAD1E1BA356A04801912D3294BCFF8');
    final kp = MlDsa65.keygen(seed);
    expect(kp.publicKey.length, MlDsa65.publicKeySize);
    expect(kp.secretKey.length, MlDsa65.secretKeySize);
    expect(
      _hexOf(Uint8List.sublistView(kp.publicKey, 0, 32)),
      '36db0b5dce98bd190cb139e80b71b49c7d7040b71c5a1f3412c46bde939192b1',
    );
    final msg = Uint8List.fromList('hello pqc'.codeUnits);
    final sig = MlDsa65.sign(msg, kp.secretKey);
    expect(sig.length, MlDsa65.signatureSize);
    expect(
      _hexOf(Uint8List.sublistView(sig, 0, 32)),
      '4bff66595087e2727d5b06477ba726007e98b5e24f31f954fe0913a480a0e472',
    );
    expect(MlDsa65.verify(msg, sig, kp.publicKey), isTrue);
    expect(
      MlDsa65.verify(Uint8List.fromList('nope'.codeUnits), sig, kp.publicKey),
      isFalse,
    );
  });
}
