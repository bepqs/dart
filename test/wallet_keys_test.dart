import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:bepqs/proto.dart' as proto;
import 'package:pointycastle/api.dart' show InvalidCipherTextException;
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

/// User wallets the web made. Each one's secret holds its IRV, so the key list
/// is read as an app reads it once it knows the IRV, with no password.
List<Map<String, dynamic>> _webWallets() {
  final file = File('test/vectors/user-wallet-hyperproof-1.3.1.json');
  expect(file.existsSync(), isTrue);
  final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
  return (data['userWallet'] as List).cast<Map<String, dynamic>>();
}

void main() {
  test('Keys.fullName names a key as keys.js does', () {
    expect(Keys.fullName('pods1-dev', 10), 'hyperproofK10://pods1-dev:0');
    expect(Keys.fullName('_wk', 22, 3), 'hyperproofK22://_wk:3');
  });

  group('Keys.fromWalletKeys', () {
    test('reads the key list of a wallet the web made', () async {
      for (final v in _webWallets()) {
        final buffer = base64Decode(v['buffer'] as String);
        final irv = proto.Message.fromBuffer(_hex(v['secret'] as String)).walletKeySecret.irv;

        final wallet = UserWallet();
        await wallet.fromBuffer(buffer);
        wallet.irv = Uint8List.fromList(irv);
        final entries = await wallet.keys.fromWalletKeys(proto.Message.fromBuffer(buffer).userWallet.keys);

        expect(
          [for (final e in entries) '${e.name} v${e.version} revoked=${e.revoked}'],
          [
            for (final k in (v['keys'] as List).cast<Map<String, dynamic>>())
              '${k['name']} v${k['version']} revoked=${k['revoked'] == true}',
          ],
        );
      }
    });

    test('reads an absent or empty list as no entries', () async {
      final wallet = UserWallet();
      await wallet.create(11);

      expect(await wallet.keys.fromWalletKeys(null), isEmpty);
      expect(await wallet.keys.fromWalletKeys(proto.WalletKeys()), isEmpty);
    });

    test('refuses a locked wallet', () async {
      final buffer = base64Decode(_webWallets().first['buffer'] as String);
      final wallet = UserWallet();
      await wallet.fromBuffer(buffer);

      await expectLater(
        wallet.keys.fromWalletKeys(proto.Message.fromBuffer(buffer).userWallet.keys),
        throwsStateError,
      );
    });

    test('reads the lists Node bepqs 1.3.2 wrote: revoked keys, positions, a machine wallet', () async {
      final file = File('test/vectors/wallet-keys-node-1.3.2.json');
      expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-wallet-keys.js');
      final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
      final wallets = (data['wallets'] as List).cast<Map<String, dynamic>>();

      expect(wallets.map((w) => w['kind']).toSet(), {'user', 'machine'});
      for (final w in wallets) {
        final buffer = base64Decode(w['buffer'] as String);
        final message = proto.Message.fromBuffer(buffer);
        final Keys keys;
        final proto.WalletKeys locked;
        if (w['kind'] == 'machine') {
          final wallet = MachineWallet();
          await wallet.fromBuffer(buffer);
          wallet.irv = _hex(w['irv'] as String);
          keys = wallet.keys;
          locked = message.machineWallet.keys;
        } else {
          final wallet = UserWallet();
          await wallet.fromBuffer(buffer);
          wallet.irv = _hex(w['irv'] as String);
          keys = wallet.keys;
          locked = message.userWallet.keys;
        }

        final expected = (w['keys'] as List).cast<Map<String, dynamic>>();
        if (expected.isEmpty) {
          // The empty list as keys.js writes it: iv and auth, no cipher.
          expect(locked.iv, isNotEmpty);
          expect(locked.cipher, isEmpty);
        }
        final entries = await keys.fromWalletKeys(locked);
        expect(
          [for (final e in entries) '${e.name} v${e.version} revoked=${e.revoked}'],
          [for (final k in expected) '${k['name']} v${k['version']} revoked=${k['revoked']}'],
          reason: '${w['kind']} wallet v${w['version']}',
        );
      }
    });

    test('refuses a list encrypted under another IRV', () async {
      final buffer = base64Decode(_webWallets().first['buffer'] as String);
      final wallet = UserWallet();
      await wallet.fromBuffer(buffer);
      wallet.irv = Uint8List(64);

      await expectLater(
        wallet.keys.fromWalletKeys(proto.Message.fromBuffer(buffer).userWallet.keys),
        throwsA(isA<InvalidCipherTextException>()),
      );
    });
  });
}
