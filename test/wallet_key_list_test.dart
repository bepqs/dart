import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:test/test.dart';

String _hexOf(Uint8List bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Map<String, dynamic> _vector() {
  final file = File('test/vectors/wallet-key-list-node-1.3.2.json');
  expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-wallet-key-list.js');
  return jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
}

Future<UserWallet> _open(Map<String, dynamic> data) async {
  final wallet = UserWallet();
  await wallet.fromBuffer(base64Decode(data['buffer'] as String));
  await wallet.unlock(data['password'] as String);
  return wallet;
}

/// The key list in the keys.js format, written as well as read, against
/// Node bepqs 1.3.2 (the same keys.js as Kipmi ID's hyperproof 1.3.1).
void main() {
  test('unlocking a Node wallet derives its listed keys as Node does', () async {
    final data = _vector();
    final wallet = await _open(data);
    final keys = (data['keys'] as List).cast<Map<String, dynamic>>();

    // Same names in the same order: keys.js re-saves the list in that order.
    expect(wallet.keys.entries.map((entry) => entry.name).toList(), [for (final k in keys) k['name']]);
    for (final k in keys) {
      final name = k['name'] as String;
      final version = k['version'] as int;
      final key = wallet.keys.list[name];
      expect(key, isNotNull, reason: name);
      expect(key!.config!.version, version, reason: name);
      expect(key.revoked, k['revoked'], reason: name);
      expect(key.keyName, name);
      expect(_hexOf(await key.toBuffer()), k['public'], reason: name);
    }
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('unlock derives a key from its full name and position, as keys.js', () async {
    final data = _vector();
    final wallet = await _open(data);
    final keys = {for (final k in (data['keys'] as List).cast<Map<String, dynamic>>()) k['name']: k['public']};

    wallet.keys.remove('pods1-dev', 22);
    final service = await wallet.keys.unlock('pods1-dev', 22);
    expect(_hexOf(await service.toBuffer()), keys['hyperproofK22://pods1-dev:0']);

    wallet.keys.remove('main', 21, 2);
    final second = await wallet.keys.unlock('main', 21, 2);
    expect(second.keyName, 'hyperproofK21://main:2');
    expect(_hexOf(await second.toBuffer()), keys['hyperproofK21://main:2']);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('saves a list Node reads (tool/interop/verify-dart-wallet-keys.js)', () async {
    final data = _vector();
    final wallet = await _open(data);
    final added = await wallet.keys.unlock('signmi-dev', 22);
    wallet.keys.list['hyperproofK22://pods1-dev:0']!.revoked = true;
    await wallet.save();

    final expected = [
      for (final entry in wallet.keys.entries)
        {
          'name': entry.name,
          'version': entry.version,
          'revoked': entry.revoked,
          if (wallet.keys.list[entry.name] != null) 'public': _hexOf(await wallet.keys.list[entry.name]!.toBuffer()),
        },
    ];
    expect(expected.map((k) => k['name']), contains(added.keyName));
    File('test/vectors/dart-wallet-keys-out.json').writeAsStringSync(jsonEncode({
      'password': data['password'],
      'buffer': base64Encode(await wallet.toBuffer()),
      'keys': expected,
    }));

    // And Dart reads it back the same.
    final copy = await _open({'buffer': base64Encode(await wallet.toBuffer()), 'password': data['password']});
    expect(
      [for (final e in copy.keys.entries) '${e.name} ${e.version} ${e.revoked}'],
      [for (final k in expected) '${k['name']} ${k['version']} ${k['revoked']}'],
    );
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('lock then unlock keeps every entry', () async {
    final data = _vector();
    final wallet = await _open(data);
    final before = [for (final e in wallet.keys.entries) '${e.name} ${e.revoked}'];

    await wallet.lock();
    expect(wallet.irv, isNull);
    expect(wallet.keys.list, isEmpty);
    await wallet.unlock(data['password'] as String);

    expect([for (final e in wallet.keys.entries) '${e.name} ${e.revoked}'], before);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('writes a key entry with the bytes keys.js writes', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    await wallet.keys.unlock('x', 22);
    final revoked = await wallet.keys.unlock('y', 22);
    revoked.revoked = true;
    final locked = await wallet.keys.toWalletKeys();

    final plain = Cipher.decryptOneShot(
      wallet.config!.algo,
      Hash.digest(wallet.config!.hash, wallet.irv!),
      Uint8List.fromList(locked.iv),
      Uint8List.fromList(locked.cipher),
      Uint8List.fromList(locked.tag),
      Uint8List.fromList(locked.auth),
    );
    // WalletKey {version 22, name}, then HP\n\n; revoked=true adds 18 01.
    // What keys.js writes, checked with Node bepqs 1.3.2 (no 18 00 for false).
    String entry(String name, {bool revoked = false}) =>
        '0816${(0x12).toRadixString(16)}${name.length.toRadixString(16).padLeft(2, '0')}'
        '${utf8.encode(name).map((b) => b.toRadixString(16).padLeft(2, '0')).join()}'
        '${revoked ? '1801' : ''}48500a0a';
    expect(_hexOf(plain), entry('hyperproofK22://x:0') + entry('hyperproofK22://y:0', revoked: true));
  });

  test('a wallet with no keys saves the empty list keys.js writes', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    final locked = await wallet.keys.toWalletKeys();

    expect(locked.iv, hasLength(wallet.config!.ivSize));
    expect(locked.auth, hasLength(wallet.config!.ivSize));
    expect(locked.cipher, isEmpty);
    expect(await wallet.keys.fromWalletKeys(locked), isEmpty);
  });

  test('world keys go in _wk and skip revoked positions', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    await wallet.keys.unlock('_wk', 22);
    wallet.keys.list['hyperproofK22://_wk:0']!.revoked = true;

    final created = await wallet.keys.generateWorldKeys();

    expect(created, unorderedEquals([12, 22]));
    expect(wallet.keys.list.keys, contains('hyperproofK22://_wk:1'));
    expect(wallet.keys.entries.map((e) => e.name), contains('hyperproofK12://_wk:0'));
  });

  test('best and agreement skip revoked keys', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    final kept = await wallet.keys.unlock('svc', 20);
    final revoked = await wallet.keys.unlock('svc', 22);
    revoked.revoked = true;

    expect(wallet.keys.best(), same(kept));
    final receiver = HybridKey();
    await receiver.unlock('peer', Uint8List(64), 22);
    expect(wallet.keys.agreement(receiver), isNull);
  });

  test('an unknown key version is refused', () async {
    final wallet = UserWallet();
    await wallet.create(11);

    await expectLater(wallet.keys.unlock('svc', 99), throwsArgumentError);
  });

  test('a locked wallet has no list to read or write', () async {
    final wallet = UserWallet();
    await wallet.create(11);
    final locked = await wallet.keys.lockList();
    wallet.irv = null;

    await expectLater(wallet.keys.toWalletKeys(), throwsStateError);
    await expectLater(wallet.keys.fromWalletKeys(locked), throwsStateError);
  });

  test('a key list that does not decrypt leaves no keys, as keys.js', () async {
    final data = _vector();
    final wallet = await _open(data);
    expect(wallet.keys.list, isNotEmpty);
    final locked = await wallet.keys.toWalletKeys();
    locked.tag = List.filled(locked.tag.length, 0);

    await expectLater(wallet.keys.unlockList(locked), throwsA(anything));
    expect(wallet.keys.list, isEmpty);
  }, timeout: const Timeout(Duration(minutes: 2)));
}
