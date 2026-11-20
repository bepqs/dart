import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:bepqs/src/proto/packet.pb.dart' as proto;
import 'package:test/test.dart';

/// The user wallet's protobuf round trip, through the public import.
///
/// addPassword cannot be used here: its 6-byte slot id is too short as an
/// Argon2id salt (see user_wallet_test.dart). The unlock test builds its slot
/// the way addPassword does, with a 16-byte id.
void main() {
  group('UserWallet buffers', () {
    test('keep the version, the public seed and the name', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      wallet.name = 'Test User Wallet';

      final copy = UserWallet();
      await copy.fromBuffer(await wallet.toBuffer());

      expect(copy.config!.version, equals(11));
      expect(copy.ps, equals(wallet.ps));
      expect(copy.name, equals('Test User Wallet'));
      expect(copy.irv, isNull);
    });

    test('read an absent name and key list back as absent', () async {
      final wallet = UserWallet();
      await wallet.create(11);

      final copy = UserWallet();
      await copy.fromBuffer(await wallet.toBuffer());
      final again = proto.Message.fromBuffer(await copy.toBuffer()).userWallet;

      expect(copy.name, isNull);
      expect(again.hasName(), isFalse);
      expect(again.hasKeys(), isFalse);
    });

    test('carry the public seed and the IRV in the secret', () async {
      final wallet = UserWallet();
      await wallet.create(11);

      final copy = UserWallet();
      await copy.setSecret(await wallet.getSecret());

      expect(copy.config!.version, equals(11));
      expect(copy.ps, equals(wallet.ps));
      expect(copy.irv, equals(wallet.irv));
    });

    test('bring the locked key list back with the secret', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      final secret = await wallet.getSecret();
      await wallet.keys.unlock('main', 22);
      await wallet.lock();

      final copy = UserWallet();
      await copy.fromBuffer(await wallet.toBuffer());
      await copy.setSecret(secret);

      expect(copy.keys.list.keys, contains('hyperproofK22://main:0'));
    });

    test('refuse the other message type', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      final buffer = await wallet.toBuffer();
      final secret = await wallet.getSecret();

      await expectLater(UserWallet().fromBuffer(secret), throwsArgumentError);
      await expectLater(UserWallet().setSecret(buffer), throwsArgumentError);
    });

    test('refuse a message of the right type without its payload', () async {
      final noWallet = proto.Message(type: proto.MessageType.USER_WALLET).writeToBuffer();
      final noSecret = proto.Message(type: proto.MessageType.KEY_SECRET).writeToBuffer();

      await expectLater(
        UserWallet().fromBuffer(noWallet),
        throwsA(isArgumentError.having((e) => e.message, 'message', 'No user wallet')),
      );
      await expectLater(
        UserWallet().setSecret(noSecret),
        throwsA(isArgumentError.having((e) => e.message, 'message', 'No secret key')),
      );
    });

    test('unlock a wallet read from bytes with its password slot', () async {
      final wallet = UserWallet();
      await wallet.create(11);
      final irv = Uint8List.fromList(wallet.irv!);
      final ps = Uint8List.fromList(wallet.ps!);
      await wallet.keys.unlock('main', 22);
      await wallet.lock();

      // Built with the generated classes rather than UserWallet.toBuffer, so a
      // mistake made the same way on write and on read still fails here.
      final buffer = proto.Message(
        type: proto.MessageType.USER_WALLET,
        userWallet: proto.UserWallet(
          version: 11,
          ps: ps,
          keyslot: [await _slot(wallet.config!, ps, irv, 'password')],
          keys: proto.Message.fromBuffer(await wallet.toBuffer()).userWallet.keys,
        ),
      ).writeToBuffer();

      final copy = UserWallet();
      await copy.fromBuffer(buffer);
      await expectLater(copy.unlock('wrong password'), throwsStateError);
      await copy.unlock('password');

      expect(copy.irv, equals(irv));
      expect(copy.keys.list.keys, contains('hyperproofK22://main:0'));
    }, timeout: const Timeout(Duration(minutes: 2)));
  });
}

/// A password slot as addPassword makes it, but with a 16-byte id.
Future<proto.UserWalletKey> _slot(
  UserWalletVersion config,
  Uint8List ps,
  Uint8List irv,
  String password,
) async {
  final id = Rng.generate(16);
  final iv = Rng.generate(config.ivSize);
  final auth = Rng.generate(config.ivSize);
  final hash = Hash.init(config.hash)
    ..update(ps)
    ..update(Uint8List.fromList(password.codeUnits));
  final key = await Kdf.digest(config.kdf, hash.digest(), id);
  final sealed = Cipher.encryptOneShot(config.algo, key, iv, irv, auth);
  return proto.UserWalletKey(id: id, iv: iv, auth: auth, tag: sealed.tag, cipher: sealed.ciphertext);
}
