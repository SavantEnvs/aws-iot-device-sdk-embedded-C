/* coreJSON validator + key/index search + iterator. Input = query, NUL, JSON document. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "core_json.h"

static volatile size_t g_sink;

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    const uint8_t *sep = memchr( data, 0, size );
    if( sep == NULL ) return -1;
    size_t qLen = ( size_t ) ( sep - data );
    size_t docLen = size - qLen - 1;
    char *doc = malloc( docLen ? docLen : 1 );
    char *q = malloc( qLen ? qLen : 1 );
    if( doc == NULL || q == NULL ) { free( doc ); free( q ); return 0; }
    memcpy( doc, sep + 1, docLen );
    memcpy( q, data, qLen );

    if( JSON_Validate( doc, docLen ) == JSONSuccess )
    {
        char *val = NULL; size_t valLen = 0; JSONTypes_t t;
        if( JSON_SearchT( doc, docLen, q, qLen, &val, &valLen, &t ) == JSONSuccess && valLen )
            g_sink = ( uint8_t ) val[ valLen - 1 ] + t;
        const char *cval = NULL;
        if( JSON_SearchConst( doc, docLen, q, qLen, &cval, &valLen, &t ) == JSONSuccess && valLen )
            g_sink = ( uint8_t ) cval[ 0 ] + t;
    }
    /* The iterator is documented for any buffer, not only validated ones. */
    size_t start = 0, next = 0; JSONPair_t pair;
    for( int i = 0; i < 4096 && JSON_Iterate( doc, docLen, &start, &next, &pair ) == JSONSuccess; i++ )
    {
        size_t s = pair.valueLength + pair.jsonType;
        if( pair.key != NULL && pair.keyLength ) s += ( uint8_t ) pair.key[ pair.keyLength - 1 ];
        if( pair.valueLength ) s += ( uint8_t ) pair.value[ 0 ];
        g_sink = s;
    }
    free( doc ); free( q );
    return 0;
}
