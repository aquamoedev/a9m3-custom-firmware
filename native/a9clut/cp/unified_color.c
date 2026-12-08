/* Unified native-ST consumers. Native output is always produced first; only
 * a stable acknowledged ST activation may replace it. No hot-path allocation. */
#include "cp_engine.h"
#include "live_origin.h"
#include "cache_common.h"
#include <limits.h>

extern void a9clut_stock_cc1(int16_t *,uint32_t,void *);
extern void a9clut_stock_matrix(int16_t *,uint32_t,void *,uint32_t);
static const void *last_grid[4];
typedef struct { uintptr_t work; uint8_t rec[576]; } gamma_slot;
static gamma_slot photo_slots[4];
static uint32_t photo_lock;

void a9clut_unified_reset(void){
    for(unsigned i=0;i<4;i++){last_grid[i]=0;photo_slots[i].work=0;}
    photo_lock=0;
}
static const a9clut_bank_payload *selected(a9clut_cp_selection *s,uint32_t *ticket){
    *ticket=a9clut_cp_read_applied_look(s);
    if(!*ticket)return 0;
    const a9clut_bank_payload *p=a9clut_cp_bank_endpoint(s->bank);
    return p && p->strength==s->strength && (p->deferred_strength || p->strength==100) ? p : 0;
}
void a9clut_unified_cc1(int16_t *out,uint32_t color,void *ctx){
    a9clut_cp_selection s;uint32_t ticket;
    const a9clut_bank_payload *p=selected(&s,&ticket);
    a9clut_stock_cc1(out,color,ctx);
    if(color || !out || !ctx || !p)return;
    const uint8_t *hdr=*(const uint8_t *const *)ctx;
    if(!hdr)return;
    int16_t delta[8]={0},raw[24],mixed[24],result[24];
    a9clut_cp_cc1_delta_helper(delta,ctx);
    for(unsigned i=0;i<8;i++){
        int v[3]={(int)out[i]-delta[i],(int)out[8+i]-out[i],(int)out[16+i]-out[i]};
        for(unsigned j=0;j<3;j++){if(v[j]<INT16_MIN || v[j]>INT16_MAX)return;raw[j*8+i]=(int16_t)v[j];}
    }
    if(!a9clut_mix_raw_cc1(mixed,raw,hdr[1]==0?p->live_cc1:p->photo_cc1,p->strength))return;
    for(unsigned i=0;i<8;i++){
        int b=mixed[i]+delta[i];int v[3]={b,b+mixed[8+i],b+mixed[16+i]};
        for(unsigned j=0;j<3;j++){if(v[j]<INT16_MIN || v[j]>INT16_MAX)return;result[j*8+i]=(int16_t)v[j];}
    }
    if(a9clut_cp_live_ticket()==ticket)cache_copy(out,result,sizeof(result));
}
void a9clut_unified_matrix(int16_t *out,uint32_t group,void *ctx,uint32_t color){
    a9clut_cp_selection s;uint32_t ticket;
    const a9clut_bank_payload *p=selected(&s,&ticket);
    a9clut_stock_matrix(out,group,ctx,color);
    if(color || !out || !ctx || !p)return;
    const uintptr_t *c=ctx;const uint8_t *hdr=(const uint8_t *)c[0],*inner=(const uint8_t *)c[1];
    if(!hdr || !inner)return;
    uint16_t d[3];cache_copy(d,inner+0x1a0,sizeof(d));int16_t result[27];
    if(!a9clut_mix_observed_matrix(result,out,hdr[1]==0?p->live_blk13:p->photo_blk13,d,group<=15?group:0,p->strength))return;
    if(a9clut_cp_live_ticket()==ticket)cache_copy(out,result,sizeof(result));
}
/* regs points to saved r0/r1/r2; the bridge preserves the native compare. */
void a9clut_unified_grid(uint32_t *regs,uint8_t *desc,uint32_t photo,void *context,uint32_t index){
    if(!regs || !desc)return;
    a9clut_cp_selection s;uint32_t ticket;
    const a9clut_bank_payload *p=selected(&s,&ticket);
    if(desc[4]==0 && p && p->has_grid && a9clut_cp_live_ticket()==ticket){
        regs[2]=(uint32_t)(uintptr_t)(photo?p->photo_grid:p->live_grid);regs[1]=1;regs[0]=0;
    }
    uint8_t *control=context ? (uint8_t *)((uintptr_t *)context)[3] : 0;
    if(index<=2 && control && (const void *)(uintptr_t)regs[2]!=last_grid[index]){
        last_grid[index]=(const void *)(uintptr_t)regs[2];control[index+0x39]=0xfe;
        if(!photo && regs[2])control[0x27]=0;
    }
}
static int take_gamma_lock(void){uint32_t zero=0;return __atomic_compare_exchange_n(&photo_lock,&zero,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);}
static void release_gamma_lock(void){__atomic_store_n(&photo_lock,0,__ATOMIC_RELEASE);}
const void *a9photo_gamma_main_override(const uint32_t *cfg,const uint8_t *work,const uint8_t *stock){
    if(!work || !take_gamma_lock())return stock;
    int free_slot=-1;
    for(unsigned i=0;i<4;i++){
        if(photo_slots[i].work==(uintptr_t)work)photo_slots[i].work=0;
        if(!photo_slots[i].work && free_slot<0)free_slot=(int)i;
    }
    uint32_t row;cache_copy(&row,work+0x10,4);unsigned col=work[0x18];
    a9clut_cp_selection s;uint32_t ticket;
    const a9clut_bank_payload *p=selected(&s,&ticket);
    const void *result=stock;
    if(free_slot>=0 && cfg && (row==0 || row==10) && col<7 && cfg[0]==0 && cfg[3]==0xff && cfg[7]==0 && cfg[6]==0 && ((const uint8_t *)cfg)[6]==1 && p){
        gamma_slot *slot=&photo_slots[free_slot];
        const uint8_t *factory=stock?stock:(const uint8_t *)(uintptr_t)a9clut_gamma_table[0][6];
        if(a9clut_mix_photo_gamma_record(slot->rec,factory,p->photo_gamma[col],p->strength,col) && a9clut_cp_live_ticket()==ticket){
            __atomic_store_n(&slot->work,(uintptr_t)work,__ATOMIC_RELEASE);result=slot->rec;
        }
    }
    release_gamma_lock();return result;
}
const void *a9photo_gamma_meta_override(const void *work,const void *stock){
    if(!work || !take_gamma_lock())return stock;
    const void *result=stock;
    for(unsigned i=0;i<4;i++)if(photo_slots[i].work==(uintptr_t)work){photo_slots[i].work=0;result=photo_slots[i].rec;break;}
    release_gamma_lock();return result;
}
