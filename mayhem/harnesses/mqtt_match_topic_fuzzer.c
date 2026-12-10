/* coreMQTT topic filter matcher: input = topic name, NUL, topic filter. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "core_mqtt.h"

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    const uint8_t *sep = memchr( data, 0, size );
    if( sep == NULL ) return -1;
    size_t nameLen = ( size_t ) ( sep - data );
    size_t filterLen = size - nameLen - 1;
    if( nameLen > UINT16_MAX || filterLen > UINT16_MAX ) return -1; /* API takes uint16_t lengths */
    bool match = false;
    ( void ) MQTT_MatchTopic( ( const char * ) data, ( uint16_t ) nameLen,
                              ( const char * ) sep + 1, ( uint16_t ) filterLen, &match );
    return 0;
}
