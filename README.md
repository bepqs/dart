Repository for MSK2 implementation in dart. Using ffi to have an interface with C code.

# Installation

Before use, please generate all library in C by following these commands:
```
cd hmac_drbg_library
cmake .
make
```

Or by having a .dylib for each C library and changing the code in `/bin` to adjust their path 
