/* Fleet Provisioning demo: the CBOR RegisterThing response parser (tinycbor) the device runs on
 * the broker's reply. First byte picks the output buffer size (to also reach the "buffer too
 * small" path), the rest is the response payload.
 *
 * parseCsrResponse (the CreateCertificateFromCsr reply) is NOT driven here: it continues to
 * cbor_value_map_find_value() after a valid-but-not-a-map response (its later lookups only test
 * cborRet, which is still CborNoError), so tinycbor's `cbor_value_is_map(map)` assertion fires on
 * almost any input and libFuzzer cannot get past it. Reproducer: parseCsrResponse("\x0a", 1, ...). */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "fleet_provisioning_serializer.h"

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    static char thing[ 128 ];
    if( size < 1 ) return -1;
    size_t l = ( data[ 0 ] & 0x01 ) ? 8 : sizeof( thing );
    ( void ) parseRegisterThingResponse( data + 1, size - 1, thing, &l );
    return 0;
}
