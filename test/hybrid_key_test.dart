import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:hyperproof/src/hybrid_key.dart';
import 'package:hyperproof/src/wrapper/rng.dart';

void main() {
  group('HybridKey', () {
    test('Create and unlock PQC key (v22)', () async {
      final key = HybridKey();
      final irv = Rng.generate(64);
      
      await key.unlock('test', irv, 22);
      
      expect(key.id, isNotNull);
      expect(key.id!.length, equals(32));
      expect(key.config!.version, equals(22));
      expect(key.config!.pqc, isTrue);
    });

    test('Create and unlock non-PQC key (v12)', () async {
      final key = HybridKey();
      final irv = Rng.generate(64);
      
      await key.unlock('test', irv, 12);
      
      expect(key.id, isNotNull);
      expect(key.config!.version, equals(12));
      expect(key.config!.pqc, isFalse);
    });

    test('Same seed produces same key', () async {
      final irv = Rng.generate(64);
      
      final key1 = HybridKey();
      await key1.unlock('test', irv, 22);
      
      final key2 = HybridKey();
      await key2.unlock('test', irv, 22);
      
      expect(key1.id, equals(key2.id));
    });

    test('Different seed produces different key', () async {
      final key1 = HybridKey();
      await key1.unlock('test', Rng.generate(64), 22);
      
      final key2 = HybridKey();
      await key2.unlock('test', Rng.generate(64), 22);
      
      expect(key1.id, isNot(equals(key2.id)));
    });

    test('Export and import public key', () async {
      final key1 = HybridKey();
      await key1.unlock('test', Rng.generate(64), 22);
      
      final buffer = await key1.toBuffer();
      
      final key2 = HybridKey();
      await key2.fromBuffer(buffer);
      
      expect(key2.id, equals(key1.id));
      expect(key2.config!.version, equals(key1.config!.version));
    });

    test('Lock clears sensitive data', () async {
      final key = HybridKey();
      await key.unlock('test', Rng.generate(64), 22);
      
      expect(key.entropy, isNotNull);
      expect(key.rand, isNotNull);
      
      key.lock();
      
      expect(key.entropy, isNull);
      expect(key.rand, isNull);
    });

    test('Encap and decap produce same secret', () async {
      final irv1 = Rng.generate(64);
      final irv2 = Rng.generate(64);
      
      final key1 = HybridKey();
      await key1.unlock('alice', irv1, 22);
      
      final key2 = HybridKey();
      await key2.unlock('bob', irv2, 22);
      
      final encapResult = await key1.encap(key2);
      final decapSecret = await key2.decap(key1, encapResult.capsule);
      
      expect(encapResult.secret, equals(decapSecret));
    });

    test('Sign and verify', () async {
      final key = HybridKey();
      await key.unlock('test', Rng.generate(64), 22);
      
      final message = Uint8List.fromList('Hello, World!'.codeUnits);
      final signature = await key.sign(message);
      
      // Should not throw
      await key.verify(message, signature);
    });

    test('Verify fails with wrong message', () async {
      final key = HybridKey();
      await key.unlock('test', Rng.generate(64), 22);
      
      final message = Uint8List.fromList('Hello, World!'.codeUnits);
      final signature = await key.sign(message);
      
      final wrongMessage = Uint8List.fromList('Wrong message'.codeUnits);
      
      expect(
        () => key.verify(wrongMessage, signature),
        throwsException,
      );
    });

    test('Get and set secret', () async {
      final key1 = HybridKey();
      await key1.unlock('test', Rng.generate(64), 22);
      
      final secret = await key1.getSecret();
      
      final key2 = HybridKey();
      await key2.setSecret(secret);
      
      expect(key2.id, equals(key1.id));
    });

    test('Explain returns info', () async {
      final key = HybridKey();
      await key.unlock('test', Rng.generate(64), 22);
      
      final info = key.explain();
      
      expect(info, isNotEmpty);
      expect(info.any((line) => line.contains('ID:')), isTrue);
      expect(info.any((line) => line.contains('UNLOCKED')), isTrue);
    });
  });
}
