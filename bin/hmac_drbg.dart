import 'dart:ffi';
import 'dart:typed_data';
import 'package:ffi/ffi.dart';
import 'dart:io';
import 'package:path/path.dart' as path;


// Function signatures
typedef HmacDrbgNewNative = Pointer<Void> Function();
typedef HmacDrbgInitNative = Void Function(Pointer<Void> drbg, Pointer<Uint8> entropy, IntPtr entropyLen, Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr, IntPtr);
typedef HmacDrbgGenerateNative = Void Function(Pointer<Void>, Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr);
typedef HmacDrbgReseedNative = Void Function(Pointer<Void> drbg, Pointer<Uint8> entropy, IntPtr entropyLen, Pointer<Uint8> additional, IntPtr additionalLen);
typedef HmacDrbgUpdateNative = Void Function(Pointer<Void>, Pointer<Uint8>, IntPtr);
typedef HmacDrbgFreeNative = Void Function(Pointer<Void>);

// Example usage
void main() {
  // Entropy, nonce, and personalization strings as Uint8List
  Uint8List entropy = Uint8List.fromList([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,0xef, 0xab, 0xcd,0xef,0xab, 0xcd,0xef, 0xab, 0xcd,0xef, 0xab, 0xcd,0xef,0xab, 0xcd,0xef,0xab]);
  Uint8List nonce = Uint8List.fromList([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,0xef]);
  Uint8List pers = Uint8List.fromList([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,0xef]);
  // Create an HMAC-DRBG instance
  HmacDrbg drbg = HmacDrbg(entropy, nonce, pers);

  var randomBytes = drbg.generate(32);
  stdout.write("[");
  for(int i = 0; i< randomBytes.length; i++){
    stdout.write("${randomBytes[i].toRadixString(16)}, ");
  }
  stdout.write("]\n");

  for(int i = 0; i< 10000; i++){
    // Generate random bytes
    drbg.generate(32);
  }

  // Update with new seed
  Uint8List newEntropy = Uint8List.fromList([0x08, 0x09, 0x0A, 0x0D, 0x0B, 0x0C, 0x0D, 0x0B, 0x0C, 0x0D, 0x0B, 0x0C, 0x0D, 0x0B, 0x0D, 0x0B, 0x0C, 0x0D, 0x0D, 0x0B, 0x0C, 0x0D, 0x0B, 0x0C, 0x0D, 0x0B, 0x0C]);
  Uint8List newAdd = Uint8List.fromList([0x0B, 0x0C]);
  drbg.reseed(newEntropy, newAdd);

  randomBytes = drbg.generate(32);
  stdout.write("[");
  for(int i = 0; i< randomBytes.length; i++){
    stdout.write("${randomBytes[i].toRadixString(16)}, ");
  }
  stdout.write("]\n");

  // Clean up
  drbg.dispose();

  print("end");
}

// Dart class to bind the C functions
class HmacDrbgBindings {
  late DynamicLibrary _lib;

  late Pointer<Void> Function() hmacDrbgNew;
  late void Function(Pointer<Void>, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int, int) hmacDrbgInit;
  late void Function(Pointer<Void>, Pointer<Uint8>, int, Pointer<Uint8>, int) hmacDrbgGenerate;
  late void Function(Pointer<Void>, Pointer<Uint8>, int) hmacDrbgUpdate;
  late void Function(Pointer<Void> drbg, Pointer<Uint8> entropy, int entropyLen, Pointer<Uint8> additional, int additionalLen) hmacDrbgReseed;
  late void Function(Pointer<Void>) hmacDrbgFree;

  HmacDrbgBindings() {
    var libraryPath = path.join(Directory.current.path, "..", 'hmac_drbg_library', 'libhmac_drbg.so');
    if(Platform.isMacOS) {
      libraryPath = path.join(Directory.current.path,"..",  'hmac_drbg_library', 'libhmac_drbg.dylib');
    }
    if(Platform.isWindows) {
      libraryPath = path.join(Directory.current.path,"..", 'hmac_drbg_library', 'Debug', 'hmac_drbg.dll');
    }

    _lib = DynamicLibrary.open(libraryPath);

    hmacDrbgNew = _lib
        .lookup<NativeFunction<HmacDrbgNewNative>>('hmacdrbg_new')
        .asFunction();
    hmacDrbgInit = _lib
        .lookup<NativeFunction<HmacDrbgInitNative>>('hmacdrbg_init')
        .asFunction();
    hmacDrbgGenerate = _lib
        .lookup<NativeFunction<HmacDrbgGenerateNative>>('hmacdrbg_generate')
        .asFunction();
    hmacDrbgUpdate = _lib
        .lookup<NativeFunction<HmacDrbgUpdateNative>>('hmacdrbg_update')
        .asFunction();
    hmacDrbgReseed = _lib
        .lookup<NativeFunction<HmacDrbgReseedNative>>('hmacdrbg_reseed')
        .asFunction();
    hmacDrbgFree = _lib
        .lookup<NativeFunction<HmacDrbgFreeNative>>('hmacdrbg_free')
        .asFunction();
  }
}

class HmacDrbg {
  final HmacDrbgBindings _bindings;
  late Pointer<Void> _drbg;

  HmacDrbg(Uint8List entropy, Uint8List nonce, Uint8List pers) 
      : _bindings = HmacDrbgBindings() {
    _drbg = _bindings.hmacDrbgNew();

    final entropyPointer = malloc<Uint8>(entropy.length);
    final noncePointer = malloc<Uint8>(nonce.length);
    final persPointer = malloc<Uint8>(pers.length);

    entropyPointer.asTypedList(entropy.length).setAll(0, entropy);
    noncePointer.asTypedList(nonce.length).setAll(0, nonce);
    persPointer.asTypedList(pers.length).setAll(0, pers);

    _bindings.hmacDrbgInit(_drbg, entropyPointer, entropy.length, noncePointer, nonce.length, persPointer, pers.length, 0);

    malloc.free(entropyPointer);
    malloc.free(noncePointer);
    malloc.free(persPointer);
  }

  Uint8List generate(int numBytes) {
    final out = malloc<Uint8>(numBytes);
    _bindings.hmacDrbgGenerate(_drbg, out, numBytes, nullptr, 0);
    final result = Uint8List.fromList(out.asTypedList(numBytes));
    malloc.free(out);
    return result;
  }

  void update(Uint8List seed) {
    final seedPointer = malloc<Uint8>(seed.length);
    seedPointer.asTypedList(seed.length).setAll(0, seed);
    _bindings.hmacDrbgUpdate(_drbg, seedPointer, seed.length);
    malloc.free(seedPointer);
  }

  void reseed(Uint8List entropy, Uint8List add){
    final entropyPointer = malloc<Uint8>(entropy.length);
    entropyPointer.asTypedList(entropy.length).setAll(0, entropy);
    final addPointer = malloc<Uint8>(add.length);
    addPointer.asTypedList(add.length).setAll(0, add);
    _bindings.hmacDrbgReseed(_drbg, entropyPointer, entropy.length, addPointer, add.length);
    malloc.free(entropyPointer);
    malloc.free(addPointer);

  }

  void dispose() {
    _bindings.hmacDrbgFree(_drbg);
  }
}