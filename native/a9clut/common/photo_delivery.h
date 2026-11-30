#ifndef A9PHOTO_DELIVERY_H
#define A9PHOTO_DELIVERY_H
#include "photo_settings_job.h"

/* Ordered, single-flight delivery of one immutable photo settings job. One
 * serialized event owner per endpoint. No I/O, waits or native dispatch.
 * Initialize once per new, drained connection with the SAME fresh nonzero
 * epoch. Never resume pending settings after a processor reset. */
typedef struct { uint32_t epoch, serial; } a9photo_id;
typedef struct { a9photo_id id; uint32_t state, crc; } a9photo_receipt;
_Static_assert(sizeof(a9photo_receipt)==16 && offsetof(a9photo_receipt,crc)==12,
               "photo receipt layout");
typedef struct {
    a9photo_id id;
    a9photo_settings_job job;
    uint32_t reserved, crc;
} a9photo_delivery;
_Static_assert(sizeof(a9photo_delivery)==2744 && offsetof(a9photo_delivery,crc)==2740,
               "photo delivery layout");

enum a9photo_state { PHOTO_IDLE, PHOTO_PENDING, PHOTO_READY, PHOTO_RUNNING,
    PHOTO_DONE, PHOTO_CANCELED, PHOTO_UNKNOWN, PHOTO_FALLBACK, PHOTO_COLLECTING,
    PHOTO_RETIRED, PHOTO_DRAIN_RUNNING, PHOTO_DRAIN_FALLBACK };
enum a9photo_action { PHOTO_NO_ACTION, PHOTO_COMPLETE, PHOTO_RUN_FALLBACK, PHOTO_STOP };
typedef struct { a9photo_delivery held; uint32_t state, parts; uint8_t original[8]; } a9photo_lane;

/* Exactly three indexed pieces, no caller-supplied write offset or
 * destination. Last payload is short. Receipt CRC and piece CRC detect
 * accidental corruption; the paired sender and session are trusted. */
enum { A9PHOTO_PART_BYTES=1000, A9PHOTO_PARTS=3 };
typedef struct {
    a9photo_id id;
    uint32_t index, delivery_crc, crc;
    uint8_t payload[A9PHOTO_PART_BYTES];
} a9photo_piece;
_Static_assert(sizeof(a9photo_piece)<=1024 &&
    (sizeof(a9photo_settings_job)+A9PHOTO_PART_BYTES-1)/A9PHOTO_PART_BYTES==A9PHOTO_PARTS,
    "fixed photo piece budget");

int a9photo_lane_init(a9photo_lane *lane, uint32_t epoch);
/* Local disconnect is never a cancellation receipt. Borrowers must return
 * before storage can be recycled. Reopening needs a paired, externally
 * fresh epoch; a monotonic check on surviving RAM cannot prove freshness
 * after a cold restart. No protocol messages are sent by these calls. */
void a9photo_lane_retire(a9photo_lane *lane);
int a9photo_lane_reopen(a9photo_lane *lane,uint32_t epoch);
const a9photo_delivery *a9photo_tx_stage(a9photo_lane *tx, const a9photo_settings_job *job,
                                         const uint8_t *native,size_t size);
size_t a9photo_tx_piece(const a9photo_lane *tx,uint32_t index,a9photo_piece *out);
int a9photo_rx_piece(a9photo_lane *rx,const a9photo_piece *p,size_t size);
const a9photo_settings_job *a9photo_rx_start(a9photo_lane *rx, uint32_t epoch,uint32_t serial);
int a9photo_rx_cancel(a9photo_lane *rx,uint32_t epoch,uint32_t serial);
int a9photo_rx_finish(a9photo_lane *rx,uint32_t epoch,uint32_t serial,int success);
int a9photo_rx_receipt(const a9photo_lane *rx,a9photo_receipt *out);
int a9photo_tx_receipt(a9photo_lane *tx,const a9photo_receipt *reply,uint8_t *fallback,size_t capacity);
int a9photo_tx_finish_fallback(a9photo_lane *tx,uint32_t epoch,uint32_t serial,int success);
#endif
