/* Known-answer functional tests over the SDK library APIs the fuzz targets exercise.
 * Built by mayhem/build.sh with normal flags; mayhem/test.sh runs it and counts PASS/FAIL. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "core_json.h"
#include "core_mqtt.h"
#include "core_http_client.h"
#include "shadow.h"
#include "jobs.h"
#include "ota_job_processor.h"
#include "defender.h"
#include "fleet_provisioning.h"
#include "sigv4.h"
#include "sha256.h"
#include "fleet_provisioning_serializer.h"

static int g_fail;
#define CHECK( name, cond ) do { if( cond ) printf( "PASS %s\n", name ); else { printf( "FAIL %s\n", name ); g_fail++; } } while( 0 )
#define EQ( p, n, s ) ( ( n ) == strlen( s ) && memcmp( ( p ), ( s ), ( n ) ) == 0 )

struct NetworkContext { const uint8_t *p; size_t n; };
static uint32_t g_time;
static uint32_t getTime( void ) { return g_time += 5; }
static int32_t netRecv( NetworkContext_t *c, void *b, size_t l )
{
    if( c->n == 0 ) return 0;
    size_t k = l < c->n ? l : c->n;
    memcpy( b, c->p, k ); c->p += k; c->n -= k;
    return ( int32_t ) k;
}
static int32_t netSend( NetworkContext_t *c, const void *b, size_t l ) { ( void ) c; ( void ) b; return ( int32_t ) l; }

static char g_topic[ 64 ], g_payload[ 64 ];
static void mqttCb( MQTTContext_t *c, MQTTPacketInfo_t *pkt, MQTTDeserializedInfo_t *d )
{
    ( void ) c;
    if( ( pkt->type & 0xF0U ) == MQTT_PACKET_TYPE_PUBLISH )
    {
        snprintf( g_topic, sizeof( g_topic ), "%.*s", ( int ) d->pPublishInfo->topicNameLength, d->pPublishInfo->pTopicName );
        snprintf( g_payload, sizeof( g_payload ), "%.*s", ( int ) d->pPublishInfo->payloadLength, ( const char * ) d->pPublishInfo->pPayload );
    }
}

static void test_json( void )
{
    char doc[] = "{\"foo\":{\"bar\":[1,\"x\"]},\"n\":42}";
    char *v; size_t vl; JSONTypes_t t;
    CHECK( "json_validate_ok", JSON_Validate( doc, strlen( doc ) ) == JSONSuccess );
    CHECK( "json_validate_bad", JSON_Validate( "{\"a\":}", 6 ) == JSONIllegalDocument );
    CHECK( "json_search_index", JSON_SearchT( doc, strlen( doc ), "foo.bar[1]", 10, &v, &vl, &t ) == JSONSuccess && EQ( v, vl, "x" ) && t == JSONString );
    CHECK( "json_search_number", JSON_SearchT( doc, strlen( doc ), "n", 1, &v, &vl, &t ) == JSONSuccess && EQ( v, vl, "42" ) && t == JSONNumber );
    CHECK( "json_search_missing", JSON_SearchT( doc, strlen( doc ), "nope", 4, &v, &vl, &t ) == JSONNotFound );
    size_t s = 0, nx = 0; JSONPair_t pr; int keys = 0;
    while( JSON_Iterate( doc, strlen( doc ), &s, &nx, &pr ) == JSONSuccess ) keys++;
    CHECK( "json_iterate_count", keys == 2 );
}

static void test_mqtt_match( void )
{
    bool m = false;
    CHECK( "mqtt_match_plus", MQTT_MatchTopic( "a/b/c", 5, "a/+/c", 5, &m ) == MQTTSuccess && m );
    CHECK( "mqtt_match_hash", MQTT_MatchTopic( "a/b", 3, "a/#", 3, &m ) == MQTTSuccess && m );
    CHECK( "mqtt_match_none", MQTT_MatchTopic( "a/b", 3, "c/#", 3, &m ) == MQTTSuccess && !m );
}

static void test_mqtt_loop( void )
{
    static const uint8_t wire[] = { 0x20, 0x02, 0x00, 0x00,                       /* CONNACK accepted */
                                    0x30, 0x07, 0x00, 0x03, 'a', '/', 'b', 'h', 'i' }; /* PUBLISH QoS0 */
    static uint8_t nb[ 256 ];
    MQTTContext_t ctx; memset( &ctx, 0, sizeof( ctx ) );
    NetworkContext_t net = { wire, sizeof( wire ) };
    TransportInterface_t tr = { 0 }; tr.recv = netRecv; tr.send = netSend; tr.pNetworkContext = &net;
    MQTTFixedBuffer_t fb = { nb, sizeof( nb ) };
    MQTTConnectInfo_t ci = { 0 }; ci.cleanSession = true; ci.pClientIdentifier = "t"; ci.clientIdentifierLength = 1;
    bool sp = true;
    g_time = 0;
    CHECK( "mqtt_init", MQTT_Init( &ctx, &tr, getTime, mqttCb, &fb ) == MQTTSuccess );
    CHECK( "mqtt_connect_connack", MQTT_Connect( &ctx, &ci, NULL, 1000, &sp ) == MQTTSuccess && !sp );
    MQTTStatus_t st = MQTT_ProcessLoop( &ctx );
    CHECK( "mqtt_publish_received", st == MQTTSuccess && strcmp( g_topic, "a/b" ) == 0 && strcmp( g_payload, "hi" ) == 0 );
}

static void test_http( void )
{
    static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello";
    static uint8_t rq[ 256 ], rb[ 512 ];
    NetworkContext_t net = { ( const uint8_t * ) resp, sizeof( resp ) - 1 };
    TransportInterface_t tr = { 0 }; tr.recv = netRecv; tr.send = netSend; tr.pNetworkContext = &net;
    HTTPRequestHeaders_t h = { 0 }; h.pBuffer = rq; h.bufferLen = sizeof( rq );
    HTTPRequestInfo_t ri = { 0 }; ri.pMethod = "GET"; ri.methodLen = 3; ri.pPath = "/"; ri.pathLen = 1;
    ri.pHost = "example.com"; ri.hostLen = 11;
    HTTPResponse_t r = { 0 }; r.pBuffer = rb; r.bufferLen = sizeof( rb ); r.getTime = getTime;
    g_time = 0;
    CHECK( "http_init_headers", HTTPClient_InitializeRequestHeaders( &h, &ri ) == HTTPSuccess &&
           strncmp( ( const char * ) rq, "GET / HTTP/1.1\r\n", 16 ) == 0 );
    CHECK( "http_send_parse", HTTPClient_Send( &tr, &h, NULL, 0, &r, 0 ) == HTTPSuccess && r.statusCode == 200 &&
           EQ( ( const char * ) r.pBody, r.bodyLen, "hello" ) );
    const char *v = NULL; size_t vl = 0;
    CHECK( "http_read_header", HTTPClient_ReadHeader( &r, "content-type", 12, &v, &vl ) == HTTPSuccess && EQ( v, vl, "text/plain" ) );
}

static void test_shadow( void )
{
    const char *t = "$aws/things/dev1/shadow/update/accepted";
    ShadowMessageType_t mt; const char *th, *sh; uint8_t tl, sl;
    CHECK( "shadow_match", Shadow_MatchTopicString( t, ( uint16_t ) strlen( t ), &mt, &th, &tl, &sh, &sl ) == SHADOW_SUCCESS &&
           mt == ShadowMessageTypeUpdateAccepted && EQ( th, tl, "dev1" ) && sl == 0 );
    const char *t2 = "$aws/things/dev1/shadow/name/cfg/get/rejected";
    CHECK( "shadow_match_named", Shadow_MatchTopicString( t2, ( uint16_t ) strlen( t2 ), &mt, &th, &tl, &sh, &sl ) == SHADOW_SUCCESS &&
           mt == ShadowMessageTypeGetRejected && EQ( sh, sl, "cfg" ) );
    CHECK( "shadow_nomatch", Shadow_MatchTopicString( "foo/bar", 7, &mt, &th, &tl, &sh, &sl ) != SHADOW_SUCCESS );
}

static void test_jobs( void )
{
    const char *msg = "{\"execution\":{\"jobId\":\"job42\",\"jobDocument\":{\"a\":1}}}";
    const char *p = NULL;
    size_t n = Jobs_GetJobId( msg, strlen( msg ), &p );
    CHECK( "jobs_get_job_id", EQ( p, n, "job42" ) );
    n = Jobs_GetJobDocument( msg, strlen( msg ), &p );
    CHECK( "jobs_get_job_doc", EQ( p, n, "{\"a\":1}" ) );
    char topic[] = "$aws/things/thing1/jobs/notify-next";
    JobsTopic_t api; char *id; uint16_t idl;
    CHECK( "jobs_match_topic", Jobs_MatchTopic( topic, strlen( topic ), "thing1", 6, &api, &id, &idl ) == JobsSuccess && api == JobsNextJobChanged );
    CHECK( "jobs_start_next_accepted", Jobs_IsStartNextAccepted( "$aws/things/thing1/jobs/start-next/accepted", 43, "thing1", 6 ) );
}

static void test_ota( void )
{
    const char *doc = "{\"afr_ota\":{\"protocols\":[\"MQTT\"],\"streamname\":\"s1\",\"files\":["
                      "{\"filepath\":\"/f1\",\"filesize\":10,\"fileid\":0,\"certfile\":\"c1\",\"sig-sha256-ecdsa\":\"AAAA\"},"
                      "{\"filepath\":\"/f2\",\"filesize\":20,\"fileid\":1,\"certfile\":\"c2\",\"sig-sha256-ecdsa\":\"BBBB\"}]}}";
    AfrOtaJobDocumentFields_t f; memset( &f, 0, sizeof( f ) );
    int8_t r = otaParser_parseJobDocFile( doc, strlen( doc ), 0, &f );
    CHECK( "ota_parse_file0", r == 1 && EQ( f.filepath, f.filepathLen, "/f1" ) && f.fileSize == 10 && EQ( f.imageRef, f.imageRefLen, "s1" ) );
    memset( &f, 0, sizeof( f ) );
    r = otaParser_parseJobDocFile( doc, strlen( doc ), 1, &f );
    CHECK( "ota_parse_file1", r == 0 && EQ( f.filepath, f.filepathLen, "/f2" ) && f.fileSize == 20 && f.fileId == 1 );
    CHECK( "ota_parse_reject", otaParser_parseJobDocFile( "{\"x\":1}", 7, 0, &f ) == -1 );
}

static void test_topics( void )
{
    const char *t = "$aws/things/dev1/defender/metrics/json/accepted";
    DefenderTopic_t api; const char *th; uint16_t tl;
    CHECK( "defender_match", Defender_MatchTopic( t, ( uint16_t ) strlen( t ), &api, &th, &tl ) == DefenderSuccess &&
           api == DefenderJsonReportAccepted && EQ( th, tl, "dev1" ) );
    const char *f = "$aws/certificates/create-from-csr/cbor/accepted";
    FleetProvisioningTopic_t fa;
    CHECK( "fleetprov_match", FleetProvisioning_MatchTopic( f, ( uint16_t ) strlen( f ), &fa ) == FleetProvisioningSuccess &&
           fa == FleetProvCborCreateCertFromCsrAccepted );
}

static void test_sigv4( void )
{
    char iso[ SIGV4_ISO_STRING_LEN ];
    CHECK( "sigv4_date", SigV4_AwsIotDateToIso8601( "2018-01-18T09:18:06Z", 20, iso, sizeof( iso ) ) == SigV4Success &&
           memcmp( iso, "20180118T091806Z", 16 ) == 0 );
    /* AWS SigV4 test suite "get-vanilla". */
    const char *hdrs = "Host: example.amazonaws.com\r\nX-Amz-Date: 20150830T123600Z\r\n\r\n";
    SigV4HttpParameters_t hp = { 0 };
    hp.pHttpMethod = "GET"; hp.httpMethodLen = 3; hp.pPath = "/"; hp.pathLen = 1;
    hp.pHeaders = hdrs; hp.headersLen = strlen( hdrs ); hp.pPayload = ""; hp.payloadLen = 0;
    mayhem_sha256_ctx hc;
    SigV4CryptoInterface_t cr = { mayhem_sha256_init, mayhem_sha256_update, mayhem_sha256_final, &hc, 64, 32 };
    SigV4Credentials_t cd = { "AKIDEXAMPLE", 11, "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", 40 };
    SigV4Parameters_t p = { 0 };
    p.pCredentials = &cd; p.pDateIso8601 = "20150830T123600Z";
    p.pAlgorithm = SIGV4_AWS4_HMAC_SHA256; p.algorithmLen = SIGV4_AWS4_HMAC_SHA256_LENGTH;
    p.pRegion = "us-east-1"; p.regionLen = 9; p.pService = "service"; p.serviceLen = 7;
    p.pCryptoInterface = &cr; p.pHttpParameters = &hp;
    char auth[ 512 ]; size_t al = sizeof( auth ); char *sig = NULL; size_t sl = 0;
    SigV4Status_t st = SigV4_GenerateHTTPAuthorization( &p, auth, &al, &sig, &sl );
    if( st == SigV4Success ) printf( "  sigv4 auth: %.*s\n", ( int ) al, auth );
    CHECK( "sigv4_get_vanilla", st == SigV4Success && EQ( sig, sl, "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31" ) );
}

static void test_cbor( void )
{
    static const uint8_t reg[] = { 0xA1, 0x69, 't', 'h', 'i', 'n', 'g', 'N', 'a', 'm', 'e', 0x64, 'd', 'e', 'v', '1' };
    char th[ 32 ]; size_t tl = sizeof( th );
    CHECK( "cbor_register_thing", parseRegisterThingResponse( reg, sizeof( reg ), th, &tl ) && tl == 4 && memcmp( th, "dev1", 4 ) == 0 );
    tl = 2;
    CHECK( "cbor_register_thing_small", !parseRegisterThingResponse( reg, sizeof( reg ), th, &tl ) );
}

int main( void )
{
    test_json(); test_mqtt_match(); test_mqtt_loop(); test_http(); test_shadow();
    test_jobs(); test_ota(); test_topics(); test_sigv4(); test_cbor();
    printf( "SELFTEST_DONE failures=%d\n", g_fail );
    return g_fail ? 1 : 0;
}
