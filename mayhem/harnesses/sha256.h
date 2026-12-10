/* Minimal SHA-256 used as the SigV4 crypto interface (the SDK leaves crypto to the caller). */
#ifndef MAYHEM_SHA256_H
#define MAYHEM_SHA256_H
#include <stdint.h>
#include <stddef.h>
typedef struct { uint32_t h[ 8 ]; uint64_t len; uint8_t buf[ 64 ]; size_t n; } mayhem_sha256_ctx;
int32_t mayhem_sha256_init( void *ctx );
int32_t mayhem_sha256_update( void *ctx, const uint8_t *in, size_t len );
int32_t mayhem_sha256_final( void *ctx, uint8_t *out, size_t outLen );
#endif
