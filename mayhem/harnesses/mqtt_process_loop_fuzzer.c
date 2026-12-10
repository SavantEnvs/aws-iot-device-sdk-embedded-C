/* coreMQTT receive path: MQTT_Connect consumes a CONNACK from the fuzz input, the client
 * then publishes (QoS1/QoS2) and subscribes so the QoS state machine has records, and
 * MQTT_ProcessLoop parses whatever the "broker" (the rest of the input) sends back. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "core_mqtt.h"

struct NetworkContext { const uint8_t *p; size_t n; };

static uint32_t g_time;
static volatile uint32_t g_sink;

static uint32_t getTime( void ) { return g_time += 5; }

static int32_t netRecv( NetworkContext_t *ctx, void *buf, size_t len )
{
    if( ctx->n == 0 ) return -1; /* peer closed: ends every loop */
    size_t k = len < ctx->n ? len : ctx->n;
    memcpy( buf, ctx->p, k );
    ctx->p += k; ctx->n -= k;
    return ( int32_t ) k;
}

static int32_t netSend( NetworkContext_t *ctx, const void *buf, size_t len )
{
    ( void ) ctx; ( void ) buf;
    return ( int32_t ) len;
}

static void eventCb( MQTTContext_t *c, MQTTPacketInfo_t *pkt, MQTTDeserializedInfo_t *info )
{
    ( void ) c;
    uint32_t s = pkt->type + info->packetIdentifier;
    if( ( pkt->type & 0xF0U ) == MQTT_PACKET_TYPE_PUBLISH && info->pPublishInfo != NULL )
    {
        const MQTTPublishInfo_t *pub = info->pPublishInfo;
        for( uint16_t i = 0; i < pub->topicNameLength; i++ ) s += ( uint8_t ) pub->pTopicName[ i ];
        for( size_t i = 0; i < pub->payloadLength; i++ ) s += ( ( const uint8_t * ) pub->pPayload )[ i ];
    }
    g_sink = s;
}

int LLVMFuzzerTestOneInput( const uint8_t *data, size_t size )
{
    static uint8_t netBuf[ 2048 ];
    MQTTPubAckInfo_t out[ 4 ], in[ 4 ];
    MQTTContext_t ctx;
    NetworkContext_t net = { data, size };
    TransportInterface_t tr = { 0 };
    MQTTFixedBuffer_t fb = { netBuf, sizeof( netBuf ) };
    bool sessionPresent = false;

    g_time = 0;
    memset( &ctx, 0, sizeof( ctx ) );
    memset( out, 0, sizeof( out ) );
    memset( in, 0, sizeof( in ) );
    tr.recv = netRecv; tr.send = netSend; tr.writev = NULL; tr.pNetworkContext = &net;

    if( MQTT_Init( &ctx, &tr, getTime, eventCb, &fb ) != MQTTSuccess ) return 0;
    if( MQTT_InitStatefulQoS( &ctx, out, 4, in, 4 ) != MQTTSuccess ) return 0;

    MQTTConnectInfo_t ci = { 0 };
    ci.cleanSession = true;
    ci.keepAliveSeconds = 0;
    ci.pClientIdentifier = "fuzz-client";
    ci.clientIdentifierLength = ( uint16_t ) strlen( ci.pClientIdentifier );
    if( MQTT_Connect( &ctx, &ci, NULL, 1000U, &sessionPresent ) != MQTTSuccess ) return 0;

    MQTTPublishInfo_t pub = { 0 };
    pub.pTopicName = "a/b"; pub.topicNameLength = 3; pub.pPayload = "x"; pub.payloadLength = 1;
    pub.qos = MQTTQoS1;
    ( void ) MQTT_Publish( &ctx, &pub, MQTT_GetPacketId( &ctx ) );
    pub.qos = MQTTQoS2;
    ( void ) MQTT_Publish( &ctx, &pub, MQTT_GetPacketId( &ctx ) );
    MQTTSubscribeInfo_t sub = { MQTTQoS2, "a/#", 3 };
    ( void ) MQTT_Subscribe( &ctx, &sub, 1, MQTT_GetPacketId( &ctx ) );

    for( int i = 0; i < 256 && net.n > 0; i++ )
    {
        if( MQTT_ProcessLoop( &ctx ) != MQTTSuccess ) break;
    }
    return 0;
}
