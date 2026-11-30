#include "evf_matrix_family.h"
#include "live_origin.h"
#include "cp_engine.h"

enum { SLOT0=0x02128228u, STRIDE=0x1a24u, INDEX=0x01b7fc77u,
       BLOCK=0x650u, MODE_MAP=0x018329e6u, FULL=0x01832a30u, COMPACT=0x01838a30u };

static unsigned byte_at(uintptr_t p) { return *(const volatile uint8_t *)p; }
static unsigned half_at(uintptr_t p) { return *(const volatile uint16_t *)p; }
static int next_block(uintptr_t b) {
    unsigned i=byte_at(INDEX);
    return i<2 && b==SLOT0+(i^1u)*STRIDE+BLOCK;
}
static unsigned family0(void) {
    unsigned f=byte_at(MODE_MAP);
    return f<=0x37u ? f : 0u;
}
static int same_inputs(const a9evf_matrix_family *f, uintptr_t b) {
    if (b!=f->block || !next_block(b) || byte_at(b+0x25u)!=0 || family0()!=f->family)
        return 0;
    for (unsigned r=0;r<3;r++)
        if (half_at(b+0x1a0u+2*r)!=f->diagonal[r]) return 0;
    return 1;
}

int a9evf_matrix_prepare(a9evf_matrix_family *f, uintptr_t b) {
    if (!f) return 0;
    f->ticket=0;
    if (!next_block(b) || byte_at(b+0x25u)!=0) return 0;
    a9clut_cp_selection s;
    uint32_t ticket=a9clut_cp_read_applied_look(&s);
    if (!ticket) return 0;
    const a9clut_bank_payload *bp=a9clut_cp_bank_endpoint(s.bank);
    if (!bp || bp->strength!=s.strength) return 0;
    f->block=b;
    f->family=(uint8_t)family0();
    for (unsigned r=0;r<3;r++) f->diagonal[r]=(uint16_t)half_at(b+0x1a0u+2*r);
    unsigned terms=f->family<32 ? 288u : 18u;
    uintptr_t base=terms==288u ? FULL+0x300u*f->family : COMPACT+0x30u*(f->family-32u);
    if (!a9clut_build_live_matrix_groups(bp,(const int16_t *)base,terms,f->diagonal,f->groups))
        return 0;
    if (!same_inputs(f,b) || ticket!=a9clut_cp_live_ticket()) return 0;
    f->ticket=ticket;
    return 1;
}

const a9evf_endpoint_group *a9evf_matrix_take(a9evf_matrix_family *f, uintptr_t b) {
    if (!f || !f->ticket) return 0;
    uint32_t t=f->ticket;
    f->ticket=0;
    return same_inputs(f,b) && a9clut_cp_live_ticket()==t ? f->groups : 0;
}

/* B = Q+0x650. The producer stores group zero at D+0x5c =
 * Q+0x2ec+0x3e4. A valid B alone says nothing about the actual D. */
static int paired_destination(uintptr_t b, uintptr_t d) {
    return (b==SLOT0+BLOCK || b==SLOT0+STRIDE+BLOCK) && d==b+0x24u;
}

int a9evf_matrix_pass_begin(a9evf_matrix_pass *p, uintptr_t b, uintptr_t d) {
    if (!p || p->state || !paired_destination(b,d) || !a9evf_matrix_prepare(&p->family,b) ||
        !a9evf_matrix_take(&p->family,b)) return 0;
    p->state=1;
    p->next_group=0;
    return 1;
}

const int16_t *a9evf_matrix_pass_read(a9evf_matrix_pass *p, uintptr_t b, uintptr_t d, unsigned g) {
    if (!p || p->state!=1) return 0;
    if (g>=16 || g!=p->next_group || !paired_destination(b,d) || !same_inputs(&p->family,b)) {
        p->state=2;
        return 0;
    }
    p->next_group++;
    return p->family.groups[g];
}

int a9evf_matrix_pass_finish(a9evf_matrix_pass *p, uintptr_t b, uintptr_t d) {
    if (!p || !p->state) return 0;
    int ok=p->state==1 && p->next_group==16 && paired_destination(b,d) && same_inputs(&p->family,b);
    p->state=0;
    return ok;
}
