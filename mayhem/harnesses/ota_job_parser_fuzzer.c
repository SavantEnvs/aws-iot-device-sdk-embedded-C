/* Jobs otaJobParser: parse an AWS IoT OTA job document (MQTT/HTTP file descriptors) the way
 * the header's example does, walking every file entry. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "ota_job_processor.h"

static volatile size_t g_sink;

static void touch( const char *p, size_t n )
{
    if( p != NULL && n ) g_sink += ( uint8_t ) p[ 0 ] + ( uint8_t ) p[ n - 1 ];
}

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    char *doc = malloc( size ? size : 1 );
    if( doc == NULL ) return 0;
    memcpy( doc, data, size );
    int8_t idx = 0;
    int guard = 0;
    do
    {
        AfrOtaJobDocumentFields_t f;
        memset( &f, 0, sizeof( f ) );
        idx = otaParser_parseJobDocFile( doc, size, ( uint8_t ) idx, &f );
        if( idx >= 0 )
        {
            touch( f.signature, f.signatureLen ); touch( f.filepath, f.filepathLen );
            touch( f.certfile, f.certfileLen ); touch( f.authScheme, f.authSchemeLen );
            touch( f.imageRef, f.imageRefLen );
            g_sink += f.fileId + f.fileSize + f.fileType;
        }
    } while( idx > 0 && ++guard < 128 );
    free( doc );
    return 0;
}
