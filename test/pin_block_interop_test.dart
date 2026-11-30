import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bepqs/bepqs.dart';
import 'package:test/test.dart';

Uint8List _hex(String value) {
  final out = Uint8List(value.length >> 1);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _hexOf(Uint8List bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// A stand-in wallet: Pin reads only its `irv`.
class _Wallet {
  _Wallet(this.irv);

  final Uint8List irv;
}

/// A wallet whose IRV is gone, as after lock().
class _LockedWallet {
  Uint8List? irv;
}

/// PIN and PinBlock against pin.js (Node bepqs 1.3.2, the same file as Kipmi
/// ID's hyperproof 1.3.1), which keeps a user's recovery key.
void main() {
  test('opens the PIN blocks Node bepqs 1.3.2 made', () async {
    final file = File('test/vectors/pin-blocks-node-1.3.2.json');
    expect(file.existsSync(), isTrue, reason: 'run tool/interop/gen-pin-blocks.js');
    final data = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;

    for (final v in (data['vectors'] as List).cast<Map<String, dynamic>>()) {
      final irv = v['irv'] as String?;
      final context = v['context'] as String?;
      final pin = PinBlock(irv == null ? null : _Wallet(_hex(irv)));
      pin.fromBuffer(_hex(v['pin'] as String));
      await pin.unlock(v['phrase'] as String, context == null ? null : _hex(context));

      expect(_hexOf(pin.private_!), v['private'], reason: v['label'] as String);
      expect(_hexOf(await pin.decrypt(_hex(v['block'] as String))), data['plaintext'], reason: v['label'] as String);
    }
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a wrong phrase does not open a Node PIN block', () async {
    final data = jsonDecode(File('test/vectors/pin-blocks-node-1.3.2.json').readAsStringSync()) as Map<String, dynamic>;
    final v = (data['vectors'] as List).cast<Map<String, dynamic>>().first;
    final pin = PinBlock()..fromBuffer(_hex(v['pin'] as String));
    await pin.unlock('not the phrase');

    await expectLater(pin.decrypt(_hex(v['block'] as String)), throwsA(anything));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('writes PIN blocks that Node opens (tool/interop/verify-dart-pin-blocks.js)', () async {
    const phrase = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
    final plain = Uint8List.fromList(utf8.encode('a payload written by Dart'));
    final irv = Uint8List.fromList(List.generate(64, (i) => 255 - i));
    final context = Uint8List.fromList(utf8.encode('rescue-context'));
    final cases = <({String label, String phrase, Uint8List? context, Uint8List? irv})>[
      (label: 'plain', phrase: phrase, context: null, irv: null),
      (label: 'non-ASCII phrase', phrase: 'clé-日本-🔑 phrase', context: null, irv: null),
      (label: 'with context', phrase: phrase, context: context, irv: null),
      (label: 'bound to a wallet', phrase: phrase, context: null, irv: irv),
    ];

    final out = <Map<String, Object?>>[];
    for (final c in cases) {
      final pin = PinBlock(c.irv == null ? null : _Wallet(c.irv!));
      await pin.generate(c.phrase, c.context);
      out.add({
        'label': c.label,
        'phrase': c.phrase,
        'context': c.context == null ? null : _hexOf(c.context!),
        'irv': c.irv == null ? null : _hexOf(c.irv!),
        'pin': _hexOf(pin.toBuffer()),
        'private': _hexOf(pin.private_!),
        'block': _hexOf(await pin.encrypt(plain)),
      });
    }
    File('test/vectors/dart-pin-blocks-out.json').writeAsStringSync(jsonEncode({'plaintext': _hexOf(plain), 'vectors': out}));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a Pin hands its keys to a PinBlock', () async {
    final pin = Pin();
    await pin.generate('1234');
    final block = await pin.toPinBlock().encrypt(Uint8List.fromList([1, 2, 3]));

    final other = PinBlock()..fromBuffer(pin.toBuffer());
    await other.unlock('1234');
    expect(await other.decrypt(block), equals([1, 2, 3]));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('PinBlock(pin), the 1.0.0 API, fails where it is called', () {
    expect(() => PinBlock(Pin()), throwsArgumentError);
  });

  test('a PIN bound to a locked wallet refuses to compute', () async {
    await expectLater(Pin(_LockedWallet()).generate('1234'), throwsStateError);
  });
}
