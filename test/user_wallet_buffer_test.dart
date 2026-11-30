import 'dart:convert';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:bepqs/src/proto/packet.pb.dart' as proto;
import 'package:test/test.dart';

/// The user wallet's protobuf round trip, through the public import.
///
/// The unlock test builds its password slot by hand, the way `addPassword()`
/// in `userWallet.js` does, so a mistake made the same way in addPassword and
/// unlock still fails here.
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

/// A password slot as `addPassword()` in `userWallet.js` makes it: the
/// secret is Argon2id over the UTF-8 password salted with the public seed,
/// the id the first idSize bytes of an HMAC of the public seed keyed with it.
Future<proto.UserWalletKey> _slot(
  UserWalletVersion config,
  Uint8List ps,
  Uint8List irv,
  String password,
) async {
  final secret = await Kdf.digest(config.kdf, Uint8List.fromList(utf8.encode(password)), ps);
  final id = (Hmac.create(config.hash, secret)..update(ps)).digest().sublist(0, config.idSize);
  final iv = Rng.generate(config.ivSize);
  final auth = Rng.generate(config.ivSize);
  final sealed = Cipher.encryptOneShot(config.algo, secret, iv, irv, auth);
  return proto.UserWalletKey(id: id, iv: iv, auth: auth, tag: sealed.tag, cipher: sealed.ciphertext);
}
