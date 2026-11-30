/* Host-only pressure and collision tests. Force a key collision in the key
 * routine here; the separate Thumb replay uses the real SHA-256 routine. */
#include <assert.h>
#include <string.h>
#include "../native/a9clut/cp/photo_inline_directory.c"
static a9clut_cp_selection selected;
a9clut_cp_state g_a9clut_cp;
static a9clut_bank_payload payload;
const a9clut_bank_payload *a9clut_cp_bank_endpoint(uint32_t b){return b<P6C_BANKS ? &payload : NULL;}
int a9clut_cp_read_selection(a9clut_cp_selection *out){*out=selected;return 1;}
static int collide;
void photo_inline_key(const uint8_t id[72],uint8_t key[16]){memset(key,0,16);key[0]=collide?id[0]:(uint8_t)(id[0]+id[48]*64u);}
int photo_inline_packet_key(const uint8_t *b,uint32_t n,uint32_t e,uint8_t key[16]){
    (void)n;(void)e;memset(key,0,16);key[0]=*b;return 1;
}
int photo_inline_restore(uint8_t *b,uint32_t n,uint32_t e,const uint8_t *id){
    (void)b;(void)n;(void)e;(void)id;return 1;
}
int main(void){
    directory d={0};uint8_t b=1;a9clut_cp_selection out={0};
    assert(a9photo_dir_open(&d,1));
    for(unsigned i=1;i<=DIRECTORY_LIMIT;i++){
        selected.bank=i-1; selected.generation=g_a9clut_cp.cache.bank[i-1].generation=i;
        assert(a9photo_dir_observe(&d)==1);
        assert(a9photo_dir_observe(&d)==1 && d.count==i);
    }
    assert(a9photo_dir_resolve(&d,&b,1,&out)==1 && out.generation==1);
    selected.generation=64;assert(a9photo_dir_observe(&d)==-1 && d.disabled);
    out.generation=99;assert(a9photo_dir_resolve(&d,&b,1,&out)==-1 && out.generation==99);
    assert(!a9photo_dir_open(&d,1) && a9photo_dir_open(&d,2));
    selected.bank=0;selected.generation=1;assert(a9photo_dir_observe(&d)==1);
    g_a9clut_cp.cache.bank[0].generation=2;
    assert(a9photo_dir_resolve(&d,&b,1,&out)==-1 && out.generation==99);
    g_a9clut_cp.cache.bank[0].generation=1;
    selected.source.slot=1;assert(a9photo_dir_observe(&d)==1 && d.count==2);
    b=65;assert(a9photo_dir_resolve(&d,&b,1,&out)==1 && out.source.slot==1);
    b=1;assert(a9photo_dir_resolve(&d,&b,1,&out)==1 && out.source.slot==0);
    collide=1;assert(a9photo_dir_observe(&d)==-1 && d.disabled);
    out.generation=99;assert(a9photo_dir_resolve(&d,&b,1,&out)==-1 && out.generation==99);
    return 0;
}
