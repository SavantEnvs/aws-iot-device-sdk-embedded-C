/* coreHTTP response receive/parse (llhttp): HTTPClient_Send with a transport whose recv()
 * serves the fuzz input as the server's response, then HTTPClient_ReadHeader. The first input
 * byte picks the request method and the receive chunk size. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "core_http_client.h"

struct NetworkContext { const uint8_t *p; size_t n; size_t chunk; };

static uint32_t g_time;
static volatile size_t g_sink;
static uint32_t getTime( void ) { return g_time += 3; }

static int32_t netRecv( NetworkContext_t *ctx, void *buf, size_t len )
{
    if( ctx->n == 0 ) return 0; /* no more data: coreHTTP times out via getTime */
    size_t k = len < ctx->n ? len : ctx->n;
    if( k > ctx->chunk ) k = ctx->chunk;
    memcpy( buf, ctx->p, k );
    ctx->p += k; ctx->n -= k;
    return ( int32_t ) k;
}

static int32_t netSend( NetworkContext_t *ctx, const void *buf, size_t len )
{
    ( void ) ctx; ( void ) buf;
    return ( int32_t ) len;
}

static void onHeader( void *pc, const char *f, size_t fl, const char *v, size_t vl, uint16_t code )
{
    ( void ) pc;
    size_t s = code + fl + vl;
    if( fl ) s += ( uint8_t ) f[ 0 ] + ( uint8_t ) f[ fl - 1 ];
    if( vl ) s += ( uint8_t ) v[ 0 ] + ( uint8_t ) v[ vl - 1 ];
    g_sink = s;
}

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    static uint8_t reqBuf[ 512 ];
    static uint8_t respBuf[ 4096 ];
    if( size < 1 ) return -1;
    uint8_t ctl = data[ 0 ];
    NetworkContext_t net = { data + 1, size - 1, ( size_t ) ( ctl & 0x3F ) + 1 };
    if( ( ctl & 0x3F ) == 0x3F ) net.chunk = sizeof( respBuf );
    TransportInterface_t tr = { 0 };
    tr.recv = netRecv; tr.send = netSend; tr.pNetworkContext = &net;
    g_time = 0;

    HTTPRequestHeaders_t hdrs = { 0 };
    hdrs.pBuffer = reqBuf; hdrs.bufferLen = sizeof( reqBuf );
    HTTPRequestInfo_t ri = { 0 };
    ri.pMethod = ( ctl & 0x40 ) ? HTTP_METHOD_HEAD : HTTP_METHOD_GET;
    ri.methodLen = strlen( ri.pMethod );
    ri.pPath = "/fuzz"; ri.pathLen = 5;
    ri.pHost = "example.com"; ri.hostLen = 11;
    ri.reqFlags = ( ctl & 0x80 ) ? HTTP_REQUEST_KEEP_ALIVE_FLAG : 0;
    if( HTTPClient_InitializeRequestHeaders( &hdrs, &ri ) != HTTPSuccess ) return 0;

    HTTPClient_ResponseHeaderParsingCallback_t cb = { onHeader, NULL };
    HTTPResponse_t resp = { 0 };
    resp.pBuffer = respBuf; resp.bufferLen = sizeof( respBuf );
    resp.pHeaderParsingCallback = &cb;
    resp.getTime = getTime;

    if( HTTPClient_Send( &tr, &hdrs, NULL, 0, &resp, 0 ) == HTTPSuccess )
    {
        const char *v = NULL; size_t vl = 0;
        if( HTTPClient_ReadHeader( &resp, "Content-Type", 12, &v, &vl ) == HTTPSuccess && vl )
            g_sink = ( uint8_t ) v[ vl - 1 ];
        if( HTTPClient_ReadHeader( &resp, "etag", 4, &v, &vl ) == HTTPSuccess && vl )
            g_sink = ( uint8_t ) v[ 0 ];
        if( resp.bodyLen ) g_sink += resp.pBody[ resp.bodyLen - 1 ];
    }
    return 0;
}
