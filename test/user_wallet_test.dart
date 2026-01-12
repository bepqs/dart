import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:hyperproof/src/wallet/user_wallet.dart';

void main() {
  group('UserWallet', () {
    test('Create user wallet v11', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      
      expect(wallet.config!.version, equals(11));
      expect(wallet.irv, isNotNull);
      expect(wallet.ps, isNotNull);
    });

    test('Add password and unlock', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      
      await wallet.addPassword('my-secure-password');
      await wallet.lock();
      
      expect(wallet.irv, isNull);
      
      await wallet.unlock('my-secure-password');
      
      expect(wallet.irv, isNotNull);
    });

    test('Multiple passwords', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      
      await wallet.addPassword('password1');
      await wallet.addPassword('password2');
      await wallet.addPassword('password3');
      
      await wallet.lock();
      
      // Can unlock with any password
      await wallet.unlock('password2');
      expect(wallet.irv, isNotNull);
    });

    test('Wrong password throws', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      
      await wallet.addPassword('correct-password');
      await wallet.lock();
      
      expect(
        () => wallet.unlock('wrong-password'),
        throwsStateError,
      );
    });

    test('Search password', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      
      final id1 = await wallet.addPassword('password1');
      await wallet.addPassword('password2');
      
      final foundId = await wallet.searchPassword('password1');
      
      expect(foundId, equals(id1));
    });

    test('Export and import wallet', () async {
      final wallet1 = UserWallet();
      await wallet1.create(11);
      wallet1.name = 'Test User Wallet';
      
      await wallet1.addPassword('my-password');
      await wallet1.lock();
      
      final buffer = await wallet1.toBuffer();
      
      final wallet2 = UserWallet();
      await wallet2.fromBuffer(buffer);
      await wallet2.unlock('my-password');
      
      expect(wallet2.config!.version, equals(wallet1.config!.version));
      expect(wallet2.ps, equals(wallet1.ps));
      expect(wallet2.name, equals(wallet1.name));
    });

    test('Derive keys from wallet', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      
      final key = await wallet.keys.unlock('main', 22);
      
      expect(key, isNotNull);
      expect(key.id, isNotNull);
    });

    test('Remove password', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      
      final id = await wallet.addPassword('password-to-remove');
      await wallet.addPassword('remaining-password');
      
      wallet.removePassword(id);
      
      await wallet.lock();
      
      // Should not work with removed password
      expect(
        () => wallet.unlock('password-to-remove'),
        throwsStateError,
      );
      
      // Should work with remaining password
      await wallet.unlock('remaining-password');
      expect(wallet.irv, isNotNull);
    });

    test('Explain returns info', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      await wallet.addPassword('test');
      
      final info = wallet.explain();
      
      expect(info, isNotEmpty);
      expect(info.any((line) => line.contains('User Wallet')), isTrue);
      expect(info.any((line) => line.contains('Password slots')), isTrue);
    });
  });
}
