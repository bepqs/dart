# Set the correct path to the folder or to openssl from brew
set(OPENSSL_ROOT_DIR /opt/homebrew/opt/openssl@3)

cmake_minimum_required(VERSION 3.7 FATAL_ERROR)
project(hmac_drbg_library VERSION 1.0.0 LANGUAGES C)

# Find OpenSSL
find_package(OpenSSL REQUIRED)

# Include the OpenSSL headers
include_directories(${OPENSSL_INCLUDE_DIR})

add_library(hmac_drbg_library SHARED hmac_drbg.c hmac_drbg.def)

# Link OpenSSL to your library
target_link_libraries(hmac_drbg_library OpenSSL::SSL OpenSSL::Crypto)

add_executable(hmac_drbg_test hmac_drbg.c)

# Link OpenSSL to your test executable if needed
target_link_libraries(hmac_drbg_test OpenSSL::SSL OpenSSL::Crypto)

set_target_properties(hmac_drbg_library PROPERTIES
    PUBLIC_HEADER hmac_drbg.h
    VERSION ${PROJECT_VERSION}
    SOVERSION 1
    OUTPUT_NAME "hmac_drbg"
    XCODE_ATTRIBUTE_CODE_SIGN_IDENTITY "Hex_Identity_ID_Goes_Here"
)
