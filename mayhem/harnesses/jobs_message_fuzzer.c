/* AWS IoT Jobs: topic matching and job message extraction. Input = topic, NUL, message. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "jobs.h"

#define THING "fuzzThing"
static volatile size_t g_sink;

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    const uint8_t *sep = memchr( data, 0, size );
    if( sep == NULL ) return -1;
    size_t tLen = ( size_t ) ( sep - data );
    size_t mLen = size - tLen - 1;
    char *topic = malloc( tLen ? tLen : 1 );
    char *msg = malloc( mLen ? mLen : 1 );
    if( topic == NULL || msg == NULL ) { free( topic ); free( msg ); return 0; }
    memcpy( topic, data, tLen );
    memcpy( msg, sep + 1, mLen );

    JobsTopic_t api = JobsInvalidTopic; char *jobId = NULL; uint16_t jobIdLen = 0;
    if( Jobs_MatchTopic( topic, tLen, THING, sizeof( THING ) - 1, &api, &jobId, &jobIdLen ) == JobsSuccess )
    {
        g_sink = api;
        if( jobId != NULL && jobIdLen ) g_sink += ( uint8_t ) jobId[ jobIdLen - 1 ];
    }
    g_sink += Jobs_IsStartNextAccepted( topic, tLen, THING, sizeof( THING ) - 1 );

    const char *id = NULL, *docp = NULL;
    size_t idLen = Jobs_GetJobId( msg, mLen, &id );
    if( id != NULL && idLen )
    {
        g_sink += ( uint8_t ) id[ idLen - 1 ];
        g_sink += Jobs_IsJobUpdateStatus( topic, tLen, id, idLen, THING, sizeof( THING ) - 1, JobUpdateStatus_Accepted );
        g_sink += Jobs_IsJobUpdateStatus( topic, tLen, id, idLen, THING, sizeof( THING ) - 1, JobUpdateStatus_Rejected );
    }
    size_t dLen = Jobs_GetJobDocument( msg, mLen, &docp );
    if( docp != NULL && dLen ) g_sink += ( uint8_t ) docp[ dLen - 1 ];
    free( topic ); free( msg );
    return 0;
}
