import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:hyperproof/src/wrapper/hash.dart';

void main() {
  group('Hash Wrapper', () {
    test('SHA-256 digest', () {
      final h = Hash.init('sha256');
      h.update(Uint8List.fromList('test'.codeUnits));
      final digest = h.digest();
      
      expect(digest.length, equals(32));
      expect(digest, isNotEmpty);
    });

    test('BLAKE2s-256 digest', () {
      final h = Hash.init('blake2s256');
      h.update(Uint8List.fromList('test'.codeUnits));
      final digest = h.digest();
      
      expect(digest.length, equals(32));
      expect(digest, isNotEmpty);
    });

    test('KECCAK-256 digest', () {
      final h = Hash.init('keccak256');
      h.update(Uint8List.fromList('test'.codeUnits));
      final digest = h.digest();
      
      expect(digest.length, equals(32));
      expect(digest, isNotEmpty);
    });

    test('One-shot digest', () {
      final data = Uint8List.fromList('hello world'.codeUnits);
      
      final sha256 = Hash.digest('sha256', data);
      final blake2s = Hash.digest('blake2s256', data);
      final keccak = Hash.digest('keccak256', data);
      
      expect(sha256.length, equals(32));
      expect(blake2s.length, equals(32));
      expect(keccak.length, equals(32));
      
      // Different algorithms should produce different outputs
      expect(sha256, isNot(equals(blake2s)));
      expect(sha256, isNot(equals(keccak)));
      expect(blake2s, isNot(equals(keccak)));
    });

    test('Multiple updates', () {
      final h = Hash.init('sha256');
      h.update(Uint8List.fromList('hello'.codeUnits));
      h.update(Uint8List.fromList(' '.codeUnits));
      h.update(Uint8List.fromList('world'.codeUnits));
      final digest = h.digest();
      
      final oneShot = Hash.digest('sha256', Uint8List.fromList('hello world'.codeUnits));
      
      expect(digest, equals(oneShot));
    });

    test('List of algorithms', () {
      final list = Hash.list();
      
      expect(list, contains('sha256'));
      expect(list, contains('blake2s256'));
      expect(list, contains('keccak256'));
    });

    test('Case insensitive algorithm lookup', () {
      final h1 = Hash.init('SHA256');
      final h2 = Hash.init('sha256');
      
      h1.update(Uint8List.fromList('test'.codeUnits));
      h2.update(Uint8List.fromList('test'.codeUnits));
      
      expect(h1.digest(), equals(h2.digest()));
    });

    test('Unknown algorithm throws', () {
      expect(() => Hash.init('unknown'), throwsArgumentError);
    });
  });
}
