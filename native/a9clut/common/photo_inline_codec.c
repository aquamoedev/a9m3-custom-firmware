/* Research codec only. Not linked by the partition builder. The caller owns
 * the exact batch copy exclusively; identity is a disjoint 72-byte record
 * from an independently verified unique publication in this epoch. No IO,
 * dispatch, lookup, epoch negotiation or permission to forward is implied. */
#include "cache_common.h"
#include "p4_json.h"
#include "photo_inline_codec.h"

enum { BATCH=2640, ID=72, KEY=16, PREFIX=23, TAG=27 };
/* Wire order is part of the research format, not the UI parameter order. */
static const uint16_t record[9]={0x1c0,0x1cc,0x1d8,0x1e4,0x6dc,0x6e8,0x6f4,0x700,0x70c};
static const uint16_t command[9]={0x402f,0x4030,0x4031,0x4032,0x40f3,0x40f4,0x40f5,0x40f6,0x40f7};
static void put(uint8_t *b,uint32_t w){for(unsigned i=0;i<4;i++)b[i]=(uint8_t)(w>>(8*i));}
static int is_batch(const uint8_t *b,uint32_t n){
    if(!b || n!=BATCH || b[0]!=5 || b[2]!=0x63 || b[3]!=0x40)return 0;
    for(unsigned i=0;i<9;i++){
        const uint8_t *r=b+record[i];
        if(r[0]!=5 || r[2]!=(uint8_t)command[i] || r[3]!=(command[i]>>8))return 0;
    }
    return 1;
}
static unsigned offset(unsigned i){return record[i/3]+9+i%3;}
void photo_inline_key(const uint8_t id[ID],uint8_t key[KEY]){
    static const uint8_t domain[]="A9M3:photo-source:v1";
    uint8_t src[sizeof(domain)+ID],sha[32];
    cache_copy(src,domain,sizeof(domain)); cache_copy(src+sizeof(domain),id,ID);
    p4_json_sha256(src,sizeof(src),sha);
    cache_copy(key,sha,KEY);
}
static void make_prefix(uint8_t *t,uint32_t epoch,const uint8_t *id){
    t[0]='P';t[1]='S';t[2]=1;put(t+3,epoch);photo_inline_key(id,t+7);
}
static uint32_t checksum(const uint8_t *b,const uint8_t *t){
    static const uint8_t zeros[3]={0};
    uint32_t c=cache_crc_update(~0u,t,PREFIX),pos=0;
    for(unsigned i=0;i<9;i++){
        unsigned next=record[i]+9;
        c=cache_crc_update(c,b+pos,next-pos);c=cache_crc_update(c,zeros,3);pos=next+3;
    }
    return ~cache_crc_update(c,b+pos,BATCH-pos);
}
/* -1 not eligible (no mutation); 0 native unchanged; 1 tagged private copy. */
int photo_inline_encode(uint8_t *b,uint32_t n,uint32_t epoch,const uint8_t *id){
    if(!is_batch(b,n))return -1;
    for(unsigned i=0;i<TAG;i++)if(b[offset(i)])return -1;
    if(!id)return 0; /* All native styles pass without a recipe or epoch. */
    if(!epoch || b[record[0]+8])return -1;
    uint8_t t[TAG];make_prefix(t,epoch,id);put(t+PREFIX,checksum(b,t));
    for(unsigned i=0;i<TAG;i++)b[offset(i)]=t[i];
    return 1;
}
/* Inspect only. A returned key is a lookup hint until restore verifies the
 * entire packet and the independently published identity. */
int photo_inline_packet_key(const uint8_t *b,uint32_t n,uint32_t epoch,uint8_t key[KEY]){
    if(!is_batch(b,n) || !key)return -1;
    uint8_t t[TAG],expect[7]={'P','S',1},any=0;
    for(unsigned i=0;i<TAG;i++){t[i]=b[offset(i)];any|=t[i];}
    if(!any)return 0;
    if(!epoch || b[record[0]+8])return -1; /* ST restriction is private-tag only. */
    put(expect+3,epoch);
    if(!cache_equal(t,expect,7))return -1;
    cache_copy(key,t+7,KEY);return 1;
}
/* Caller has already resolved a unique candidate; NULL means absent or ambiguous.
 * On failure preserve the entire input. Never dispatch an unverified tagged buffer. */
int photo_inline_restore(uint8_t *b,uint32_t n,uint32_t epoch,const uint8_t *id){
    if(!is_batch(b,n))return -1;
    uint8_t actual[TAG],want[TAG],any=0;
    for(unsigned i=0;i<TAG;i++){actual[i]=b[offset(i)];any|=actual[i];}
    if(!any)return 0;
    if(!epoch || b[record[0]+8] || !id)return -1;
    make_prefix(want,epoch,id);put(want+PREFIX,checksum(b,want));
    if(!cache_equal(actual,want,TAG))return -1;
    for(unsigned i=0;i<TAG;i++)b[offset(i)]=0;
    return 1;
}
