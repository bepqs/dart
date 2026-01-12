import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:hyperproof/src/keyslot.dart';
import 'package:hyperproof/src/hybrid_key.dart';
import 'package:hyperproof/src/wrapper/rng.dart';

void main() {
  group('Keyslot', () {
    test('Generate keyslot', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      expect(keyslot.id, isNotNull);
      expect(keyslot.secret, isNotNull);
      expect(keyslot.config!.version, equals(11));
    });

    test('Allow and unlock with HybridKey', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      final key = HybridKey();
      await key.unlock('test', Rng.generate(64), 22);
      
      await keyslot.allow(key);
      
      // Export and reimport
      final buffer = await keyslot.toBuffer();
      
      final keyslot2 = Keyslot();
      await keyslot2.fromBuffer(buffer);
      await keyslot2.unlock(key);
      
      expect(keyslot2.secret, isNotNull);
    });

    test('Derive key from keyslot', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      final derivedKey = await keyslot.getKey('encryption-key');
      
      expect(derivedKey, isNotNull);
      expect(derivedKey.length, equals(32));
    });

    test('Same name produces same derived key', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      final key1 = await keyslot.getKey('my-key');
      final key2 = await keyslot.getKey('my-key');
      
      expect(key1, equals(key2));
    });

    test('Different names produce different keys', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      final key1 = await keyslot.getKey('key-1');
      final key2 = await keyslot.getKey('key-2');
      
      expect(key1, isNot(equals(key2)));
    });

    test('Multiple keys can access keyslot', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      final alice = HybridKey();
      await alice.unlock('alice', Rng.generate(64), 22);
      
      final bob = HybridKey();
      await bob.unlock('bob', Rng.generate(64), 22);
      
      await keyslot.allow(alice);
      await keyslot.allow(bob);
      
      // Both should be able to derive the same key
      final buffer = await keyslot.toBuffer();
      
      final ks1 = Keyslot();
      await ks1.fromBuffer(buffer);
      await ks1.unlock(alice);
      final key1 = await ks1.getKey('shared');
      
      final ks2 = Keyslot();
      await ks2.fromBuffer(buffer);
      await ks2.unlock(bob);
      final key2 = await ks2.getKey('shared');
      
      expect(key1, equals(key2));
    });

    test('Revoke access', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      final key = HybridKey();
      await key.unlock('test', Rng.generate(64), 22);
      
      await keyslot.allow(key);
      keyslot.revoke(key);
      
      final buffer = await keyslot.toBuffer();
      
      final ks2 = Keyslot();
      await ks2.fromBuffer(buffer);
      
      expect(
        () => ks2.unlock(key),
        throwsStateError,
      );
    });

    test('Lock clears secret', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      expect(keyslot.secret, isNotNull);
      
      keyslot.lock();
      
      expect(keyslot.secret, isNull);
    });

    test('Locked keyslot cannot derive keys', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      keyslot.lock();
      
      expect(
        () => keyslot.getKey('test'),
        throwsStateError,
      );
    });
  });
}
