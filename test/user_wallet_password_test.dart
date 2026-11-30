import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:bepqs/proto.dart' as proto;
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(Uint8List bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// The user wallet's password slots against `userWallet.js` (Node bepqs
/// 1.3.2, the same file as Kipmi ID's hyperproof 1.3.1).
void main() {
  test('opens every slot of wallets Node bepqs 1.3.2 made', () async {
    final file = File('test/vectors/user-wallet-passwords-node-1.3.2.json');
    expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-user-wallet-passwords.js');
    final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    final wallets = (data['wallets'] as List).cast<Map<String, dynamic>>();

    expect({for (final w in wallets) w['version']}, Config.userWalletVersions.keys.toSet());
    for (final w in wallets) {
      final buffer = base64Decode(w['buffer'] as String);
      final slots = (w['slots'] as List).cast<Map<String, dynamic>>();
      for (final slot in slots) {
        final wallet = UserWallet();
        await wallet.fromBuffer(buffer);
        expect(wallet.passwordCount, slots.length);

        final password = _hex(slot['password'] as String);
        expect(_hexOf((await wallet.searchPasswordBytes(password))!), slot['id'], reason: 'v${w['version']} slot id');
        await wallet.unlockBytes(password);
        expect(_hexOf(wallet.irv!), w['irv'], reason: 'v${w['version']} irv');
      }

      final text = slots.firstWhere((slot) => slot['text'] != null);
      final wallet = UserWallet();
      await wallet.fromBuffer(buffer);
      await wallet.unlock(text['text'] as String);
      expect(_hexOf(wallet.irv!), w['irv'], reason: 'v${w['version']} unlock(String)');
      await expectLater(wallet.unlock('not the password'), throwsStateError);
    }
  }, timeout: const Timeout(Duration(minutes: 3)));

  test('writes slots that Node opens (tool/interop/verify-dart-user-wallet.js)', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    const passwords = ['Correct-Horse-7k!', 'Pässwörd-日本-🔑'];
    final prf = Uint8List.fromList(List.generate(32, (i) => 0x40 + i));
    final slots = <Map<String, String>>[];
    for (final password in passwords) {
      slots.add({'password': _hexOf(Uint8List.fromList(utf8.encode(password))), 'id': _hexOf(await wallet.addPassword(password))});
    }
    slots.add({'password': _hexOf(prf), 'id': _hexOf(await wallet.addPasswordBytes(prf))});

    final out = {
      'version': 11,
      'irv': _hexOf(wallet.irv!),
      'buffer': base64Encode(await wallet.toBuffer()),
      'slots': slots,
    };
    File('test/vectors/dart-user-wallet-out.json').writeAsStringSync(jsonEncode(out));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('the same password again replaces its slot in place', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    final first = await wallet.addPassword('first');
    final second = await wallet.addPassword('second');
    final third = await wallet.addPassword('third');
    final again = await wallet.addPassword('first');

    expect(again, equals(first));
    expect(wallet.passwordCount, 3);
    // In place, as the JS keyslot map keeps a replaced key's position.
    final slots = proto.Message.fromBuffer(await wallet.toBuffer()).userWallet.keyslot;
    expect([for (final slot in slots) _hexOf(Uint8List.fromList(slot.id))], [
      _hexOf(first),
      _hexOf(second),
      _hexOf(third),
    ]);

    final copy = UserWallet();
    await copy.fromBuffer(await wallet.toBuffer());
    expect(await copy.searchPassword('first'), equals(first));
    expect(await copy.searchPassword('second'), equals(second));
    await copy.unlock('first');
    expect(copy.irv, equals(wallet.irv));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a password that is not in the wallet is not found', () async {
    final wallet = UserWallet();
    await wallet.create(10);
    await wallet.addPassword('password');

    expect(await wallet.searchPassword('other'), isNull);
    expect(await wallet.searchPasswordBytes(Uint8List(32)), isNull);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a repeated slot id reads as one slot, as the JS keyslot map', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    final first = await wallet.addPassword('first');
    final second = await wallet.addPassword('second');
    final before = proto.Message.fromBuffer(await wallet.toBuffer());
    await wallet.addPassword('first');
    final again = proto.Message.fromBuffer(await wallet.toBuffer()).userWallet.keyslot.first;

    // Node's map keeps the first position and the last slot for an id.
    final message = proto.Message.fromBuffer(before.writeToBuffer());
    message.userWallet.keyslot.add(again);
    final copy = UserWallet();
    await copy.fromBuffer(message.writeToBuffer());

    expect(copy.passwordCount, 2);
    final slots = proto.Message.fromBuffer(await copy.toBuffer()).userWallet.keyslot;
    expect([for (final slot in slots) _hexOf(Uint8List.fromList(slot.id))], [_hexOf(first), _hexOf(second)]);
    expect(slots.first.iv, again.iv);
    await copy.unlock('first');
    expect(copy.irv, equals(wallet.irv));
  }, timeout: const Timeout(Duration(minutes: 2)));
}
