/* Device Shadow: parse an incoming MQTT topic string, then re-assemble it. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "shadow.h"

static volatile size_t g_sink;

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    if( size > UINT16_MAX ) return -1; /* API takes a uint16_t length */
    ShadowMessageType_t type; const char *thing = NULL, *shadow = NULL;
    uint8_t thingLen = 0, shadowLen = 0;
    if( Shadow_MatchTopicString( ( const char * ) data, ( uint16_t ) size, &type,
                                 &thing, &thingLen, &shadow, &shadowLen ) == SHADOW_SUCCESS )
    {
        char buf[ 512 ]; uint16_t outLen = 0;
        g_sink = type + thingLen + shadowLen;
        if( thingLen ) g_sink += ( uint8_t ) thing[ thingLen - 1 ];
        if( shadowLen ) g_sink += ( uint8_t ) shadow[ shadowLen - 1 ];
        if( Shadow_AssembleTopicString( ( ShadowTopicStringType_t ) ( type % ShadowTopicStringTypeMaxNum ),
                                        thing, thingLen, shadow, shadowLen,
                                        buf, sizeof( buf ), &outLen ) == SHADOW_SUCCESS && outLen )
            g_sink += ( uint8_t ) buf[ outLen - 1 ];
    }
    return 0;
}
