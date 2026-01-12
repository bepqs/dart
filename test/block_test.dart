import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:hyperproof/src/block.dart';
import 'package:hyperproof/src/hybrid_key.dart';
import 'package:hyperproof/src/keyslot.dart';
import 'package:hyperproof/src/wrapper/rng.dart';

void main() {
  group('Block Cipher', () {
    test('Encrypt and decrypt with HybridKeys', () async {
      final alice = HybridKey();
      await alice.unlock('alice', Rng.generate(64), 22);
      
      final bob = HybridKey();
      await bob.unlock('bob', Rng.generate(64), 22);
      
      final message = Uint8List.fromList('Hello, quantum-safe world!'.codeUnits);
      
      final cipher = Block(11);
      cipher.setEmitter(alice);
      cipher.setReceiver(bob);
      
      final ciphertext = await cipher.encrypt(message);
      
      final decipher = Block(11);
      decipher.setEmitter(alice);
      decipher.setReceiver(bob);
      
      final plaintext = await decipher.decrypt(ciphertext);
      
      expect(plaintext, equals(message));
    });

    test('Encrypt with signature', () async {
      final alice = HybridKey();
      await alice.unlock('alice', Rng.generate(64), 22);
      
      final bob = HybridKey();
      await bob.unlock('bob', Rng.generate(64), 22);
      
      final message = Uint8List.fromList('Signed message'.codeUnits);
      
      final cipher = Block(11);
      cipher.setEmitter(alice);
      cipher.setReceiver(bob);
      
      final ciphertext = await cipher.encrypt(message, true);
      
      final decipher = Block(11);
      decipher.setEmitter(alice);
      decipher.setReceiver(bob);
      
      final plaintext = await decipher.decrypt(ciphertext, true);
      
      expect(plaintext, equals(message));
    });

    test('Encrypt and decrypt with Keyslot', () async {
      final keyslot = Keyslot();
      await keyslot.generate(11);
      
      final message = Uint8List.fromList('Keyslot encrypted message'.codeUnits);
      
      final cipher = Block(11);
      cipher.setEmitter(keyslot);
      
      final ciphertext = await cipher.encrypt(message);
      
      final decipher = Block(11);
      decipher.setReceiver(keyslot);
      
      final plaintext = await decipher.decrypt(ciphertext);
      
      expect(plaintext, equals(message));
    });

    test('Decryption fails with wrong key', () async {
      final alice = HybridKey();
      await alice.unlock('alice', Rng.generate(64), 22);
      
      final bob = HybridKey();
      await bob.unlock('bob', Rng.generate(64), 22);
      
      final charlie = HybridKey();
      await charlie.unlock('charlie', Rng.generate(64), 22);
      
      final message = Uint8List.fromList('Secret message'.codeUnits);
      
      final cipher = Block(11);
      cipher.setEmitter(alice);
      cipher.setReceiver(bob);
      
      final ciphertext = await cipher.encrypt(message);
      
      final decipher = Block(11);
      decipher.setEmitter(alice);
      decipher.setReceiver(charlie); // Wrong receiver
      
      expect(
        () => decipher.decrypt(ciphertext),
        throwsException,
      );
    });

    test('Different versions', () async {
      for (final version in [10, 11, 12]) {
        final alice = HybridKey();
        await alice.unlock('alice', Rng.generate(64), 22);
        
        final bob = HybridKey();
        await bob.unlock('bob', Rng.generate(64), 22);
        
        final message = Uint8List.fromList('Test v$version'.codeUnits);
        
        final cipher = Block(version);
        cipher.setEmitter(alice);
        cipher.setReceiver(bob);
        
        final ciphertext = await cipher.encrypt(message);
        
        final decipher = Block(version);
        decipher.setEmitter(alice);
        decipher.setReceiver(bob);
        
        final plaintext = await decipher.decrypt(ciphertext);
        
        expect(plaintext, equals(message));
      }
    });
  });
}
