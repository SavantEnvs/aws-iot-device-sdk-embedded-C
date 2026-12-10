/* Device Defender and Fleet Provisioning topic parsers on the same incoming topic. */
#include <stdint.h>
#include <stddef.h>
#include "defender.h"
#include "fleet_provisioning.h"

static volatile size_t g_sink;

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    if( size > UINT16_MAX ) return -1; /* both APIs take a uint16_t length */
    DefenderTopic_t api; const char *thing = NULL; uint16_t thingLen = 0;
    if( Defender_MatchTopic( ( const char * ) data, ( uint16_t ) size, &api, &thing, &thingLen ) == DefenderSuccess )
    {
        g_sink = api + thingLen;
        if( thing != NULL && thingLen ) g_sink += ( uint8_t ) thing[ thingLen - 1 ];
    }
    FleetProvisioningTopic_t fapi;
    if( FleetProvisioning_MatchTopic( ( const char * ) data, ( uint16_t ) size, &fapi ) == FleetProvisioningSuccess )
        g_sink += fapi;
    return 0;
}
