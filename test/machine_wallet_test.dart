import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:bepqs/src/wallet/machine_wallet.dart';
import 'package:bepqs/src/config.dart';
import 'package:bepqs/src/proto/packet.pb.dart' as proto;

void main() {
  group('MachineWallet', () {
    test('Create machine wallet v11', () async {
      final wallet = MachineWallet();
      await wallet.create(11);
      
      expect(wallet.config!.version, equals(11));
      expect(wallet.irv, isNotNull);
      expect(wallet.irv!.length, equals(wallet.config!.cipherSize));
      expect(wallet.ps, isNotNull);
      expect(wallet.ps!.length, equals(wallet.config!.psSize));
    });

    test('Lock and unlock wallet', () async {
      final wallet = MachineWallet();
      await wallet.create(11);
      
      final originalIrv = Uint8List.fromList(wallet.irv!);
      
      final secret = await wallet.lock();
      
      expect(wallet.irv, isNull);
      expect(secret, isNotNull);
      expect(secret.length, equals(wallet.config!.keySize));
      
      await wallet.unlock(secret);
      
      expect(wallet.irv, isNotNull);
      expect(wallet.irv, equals(originalIrv));
    });

    test('Export and import wallet', () async {
      final wallet1 = MachineWallet();
      await wallet1.create(11);
      wallet1.name = 'Test Wallet';
      
      final secret = await wallet1.lock();
      final buffer = await wallet1.toBuffer();
      
      final wallet2 = MachineWallet();
      await wallet2.fromBuffer(buffer);
      await wallet2.unlock(secret);
      
      expect(wallet2.config!.version, equals(wallet1.config!.version));
      expect(wallet2.ps, equals(wallet1.ps));
      expect(wallet2.name, equals(wallet1.name));
    });

    test('An absent key list or name stays absent', () async {
      final wallet = MachineWallet();
      await wallet.create(11);
      await wallet.save(Uint8List(32));
      final saved = proto.Message.fromBuffer(await wallet.toBuffer());
      final bare = saved.machineWallet
        ..clearKeys()
        ..clearName();
      final buffer = proto.Message(type: proto.MessageType.MACHINE_WALLET, machineWallet: bare).writeToBuffer();

      final copy = MachineWallet();
      await copy.fromBuffer(buffer);
      final again = proto.Message.fromBuffer(await copy.toBuffer()).machineWallet;

      expect(copy.name, isNull);
      expect(again.hasKeys(), isFalse);
      expect(again.hasName(), isFalse);
    });

    test('Derive keys from wallet', () async {
      final wallet = MachineWallet();
      await wallet.create(11);
      
      final key = await wallet.keys.unlock('main', 22);
      
      expect(key, isNotNull);
      expect(key.id, isNotNull);
      expect(key.config!.version, equals(22));
    });

    test('Keys survive lock/unlock', () async {
      final wallet = MachineWallet();
      await wallet.create(11);
      
      final key1 = await wallet.keys.unlock('main', 22);
      final keyId = key1.id;
      
      final secret = await wallet.lock();
      await wallet.unlock(secret);
      
      final key2 = await wallet.keys.unlock('main', 22);
      
      expect(key2.id, equals(keyId));
    });

    test('Get and set secret', () async {
      final wallet1 = MachineWallet();
      await wallet1.create(11);
      
      final secretBuffer = await wallet1.getSecret();
      
      final wallet2 = MachineWallet();
      await wallet2.setSecret(secretBuffer);
      
      expect(wallet2.ps, equals(wallet1.ps));
      expect(wallet2.irv, equals(wallet1.irv));
    });

    test('Different versions', () async {
      for (final version in [10, 11, 12]) {
        final wallet = MachineWallet();
        await wallet.create(version);
        
        expect(wallet.config!.version, equals(version));
        
        final secret = await wallet.lock();
        await wallet.unlock(secret);
      }
    });

    test('Explain returns info', () async {
      final wallet = MachineWallet();
      await wallet.create(11);
      
      final info = wallet.explain();
      
      expect(info, isNotEmpty);
      expect(info.any((line) => line.contains('Machine Wallet')), isTrue);
    });
  });
}
