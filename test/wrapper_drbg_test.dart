import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:hyperproof/src/wrapper/drbg.dart';

void main() {
  group('DRBG Wrapper', () {
    test('Create DRBG instance', () async {
      final entropy = Uint8List.fromList(List.generate(64, (i) => i));
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      final drbg = await Drbg.create('sha256', entropy, nonce);
      
      expect(drbg, isNotNull);
    });

    test('Generate random bytes', () async {
      final entropy = Uint8List.fromList(List.generate(64, (i) => i));
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      final drbg = await Drbg.create('sha256', entropy, nonce);
      final random = await drbg.generate(32);
      
      expect(random.length, equals(32));
    });

    test('Deterministic output', () async {
      final entropy = Uint8List.fromList(List.generate(64, (i) => i));
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      final drbg1 = await Drbg.create('sha256', entropy, nonce);
      final drbg2 = await Drbg.create('sha256', entropy, nonce);
      
      final random1 = await drbg1.generate(32);
      final random2 = await drbg2.generate(32);
      
      expect(random1, equals(random2));
    });

    test('Different entropy produces different output', () async {
      final entropy1 = Uint8List.fromList(List.generate(64, (i) => i));
      final entropy2 = Uint8List.fromList(List.generate(64, (i) => i + 1));
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      final drbg1 = await Drbg.create('sha256', entropy1, nonce);
      final drbg2 = await Drbg.create('sha256', entropy2, nonce);
      
      final random1 = await drbg1.generate(32);
      final random2 = await drbg2.generate(32);
      
      expect(random1, isNot(equals(random2)));
    });

    test('Generate different sizes', () async {
      final entropy = Uint8List.fromList(List.generate(64, (i) => i));
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      final drbg = await Drbg.create('sha256', entropy, nonce);
      
      final r16 = await drbg.generate(16);
      final r64 = await drbg.generate(64);
      final r128 = await drbg.generate(128);
      
      expect(r16.length, equals(16));
      expect(r64.length, equals(64));
      expect(r128.length, equals(128));
    });

    test('Reseed changes output', () async {
      final entropy = Uint8List.fromList(List.generate(64, (i) => i));
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      final drbg = await Drbg.create('sha256', entropy, nonce);
      final before = await drbg.generate(32);
      
      await drbg.reseed(Uint8List.fromList(List.generate(64, (i) => i * 2)));
      final after = await drbg.generate(32);
      
      expect(before, isNot(equals(after)));
    });

    test('BLAKE2s256 DRBG', () async {
      final entropy = Uint8List.fromList(List.generate(64, (i) => i));
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      final drbg = await Drbg.create('blake2s256', entropy, nonce);
      final random = await drbg.generate(32);
      
      expect(random.length, equals(32));
    });

    test('Insufficient entropy throws', () async {
      final entropy = Uint8List.fromList([1, 2, 3]); // Too short
      final nonce = Uint8List.fromList('test-nonce'.codeUnits);
      
      expect(
        () => Drbg.create('sha256', entropy, nonce),
        throwsArgumentError,
      );
    });
  });
}
