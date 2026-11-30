import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:bepqs/src/pin.dart';

void main() {
  group('Pin', () {
    test('Generate and unlock PIN', () async {
      final pin = Pin();
      await pin.generate('1234');
      
      expect(pin.public_, isNotNull);
      expect(pin.private_, isNotNull);
      
      pin.lock();
      expect(pin.private_, isNull);
      
      await pin.unlock('1234');
      expect(pin.private_, isNotNull);
    });

    test('Wrong PIN produces different private key', () async {
      final pin = Pin();
      await pin.generate('1234');
      
      final correctPrivate = Uint8List.fromList(pin.private_!);
      
      pin.lock();
      await pin.unlock('9999'); // Wrong PIN
      
      // Note: PIN unlock doesn't throw, it just produces different key
      // Real verification happens at decryption time
      expect(pin.private_, isNotNull);
      expect(pin.private_, isNot(equals(correctPrivate)));
    });

    test('Export and import PIN', () async {
      final pin1 = Pin();
      await pin1.generate('5678');
      
      final buffer = pin1.toBuffer();
      
      final pin2 = Pin();
      pin2.fromBuffer(buffer);
      
      expect(pin2.public_, equals(pin1.public_));
      expect(pin2.config!.version, equals(pin1.config!.version));
      
      await pin2.unlock('5678');
      expect(pin2.private_, isNotNull);
    });

    test('PIN with context', () async {
      final context = Uint8List.fromList('my-app-context'.codeUnits);
      
      final pin = Pin();
      await pin.generate('1234', context);
      
      pin.lock();
      
      await pin.unlock('1234', context);
      expect(pin.private_, isNotNull);
    });

    test('Different contexts produce different keys', () async {
      final context1 = Uint8List.fromList('context-1'.codeUnits);
      final context2 = Uint8List.fromList('context-2'.codeUnits);
      
      final pin = Pin();
      await pin.generate('1234', context1);
      final private1 = Uint8List.fromList(pin.private_!);
      
      // Regenerate with different context
      await pin.generate('1234', context2);
      final private2 = pin.private_!;
      
      expect(private1, isNot(equals(private2)));
    });

    test('PinBlock encrypt and decrypt', () async {
      final pin = Pin();
      await pin.generate('1234');
      
      final pinBlock = pin.toPinBlock();
      
      final message = Uint8List.fromList('Secret PIN data'.codeUnits);
      final ciphertext = await pinBlock.encrypt(message);
      
      final plaintext = await pinBlock.decrypt(ciphertext);
      
      expect(plaintext, equals(message));
    });

    test('PinBlock decrypt fails with wrong PIN', () async {
      final pin1 = Pin();
      await pin1.generate('1234');
      
      final pinBlock1 = pin1.toPinBlock();
      final message = Uint8List.fromList('Secret'.codeUnits);
      final ciphertext = await pinBlock1.encrypt(message);
      
      final pin2 = Pin();
      pin2.fromBuffer(pin1.toBuffer());
      await pin2.unlock('9999'); // Wrong PIN
      
      final pinBlock2 = pin2.toPinBlock();
      
      expect(
        () => pinBlock2.decrypt(ciphertext),
        throwsException,
      );
    });
  });
}
