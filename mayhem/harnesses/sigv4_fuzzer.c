/* SigV4: canonical request construction (path/query/header parsing, URI encoding, sorting)
 * and signing. Input: flags byte, then NUL-separated method, path, query, headers, payload;
 * the date also goes through SigV4_AwsIotDateToIso8601 when the last field parses as one. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "sigv4.h"
#include "sha256.h"

static volatile size_t g_sink;

static const char *field( const uint8_t **p, const uint8_t *end, size_t *len )
{
    const uint8_t *s = *p;
    const uint8_t *e = memchr( s, 0, ( size_t ) ( end - s ) );
    if( e == NULL ) e = end;
    *len = ( size_t ) ( e - s );
    *p = ( e < end ) ? e + 1 : end;
    return ( const char * ) s;
}

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    if( size < 1 ) return -1;
    /* Own copy so the library only sees exactly the bytes it was given. */
    uint8_t *buf = malloc( size );
    if( buf == NULL ) return 0;
    memcpy( buf, data, size );
    const uint8_t *p = buf + 1, *end = buf + size;
    uint32_t flags = buf[ 0 ] & 0x1FU;

    SigV4HttpParameters_t http = { 0 };
    http.flags = flags;
    http.pHttpMethod = field( &p, end, &http.httpMethodLen );
    http.pPath = field( &p, end, &http.pathLen );
    http.pQuery = field( &p, end, &http.queryLen );
    http.pHeaders = field( &p, end, &http.headersLen );
    size_t dateLen;
    const char *date = field( &p, end, &dateLen );
    http.pPayload = field( &p, end, &http.payloadLen );

    char iso[ SIGV4_ISO_STRING_LEN + 1 ] = "20150830T123600Z";
    char isoOut[ SIGV4_ISO_STRING_LEN ];
    if( SigV4_AwsIotDateToIso8601( date, dateLen, isoOut, sizeof( isoOut ) ) == SigV4Success )
        memcpy( iso, isoOut, SIGV4_ISO_STRING_LEN );

    mayhem_sha256_ctx hctx;
    SigV4CryptoInterface_t crypto = { mayhem_sha256_init, mayhem_sha256_update, mayhem_sha256_final,
                                      &hctx, 64, 32 };
    SigV4Credentials_t creds = { "AKIAIOSFODNN7EXAMPLE", 20, "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", 40 };
    SigV4Parameters_t params = { 0 };
    params.pCredentials = &creds;
    params.pDateIso8601 = iso;
    params.pAlgorithm = SIGV4_AWS4_HMAC_SHA256; params.algorithmLen = SIGV4_AWS4_HMAC_SHA256_LENGTH;
    params.pRegion = "us-east-1"; params.regionLen = 9;
    params.pService = "iotdevicegateway"; params.serviceLen = 16;
    params.pCryptoInterface = &crypto;
    params.pHttpParameters = &http;

    char auth[ 2048 ]; size_t authLen = sizeof( auth ); char *sig = NULL; size_t sigLen = 0;
    if( SigV4_GenerateHTTPAuthorization( &params, auth, &authLen, &sig, &sigLen ) == SigV4Success && sigLen )
        g_sink = ( uint8_t ) sig[ sigLen - 1 ] + authLen;
    free( buf );
    return 0;
}
