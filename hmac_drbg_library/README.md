# HMAC DRBG

C implementation of [HMAC DRBG][0].

## Installation

Before being able to use the code, please install OpenSSL (with homebrew for exemple) and, if necessary, change the path in `CMakeLists.txt`

If you want to use this library with dart and dart:ffi, please use the following commands:
```
cmake .
make
```

[0]: http://csrc.nist.gov/groups/ST/toolkit/documents/rng/HashBlockCipherDRBG.pdf
