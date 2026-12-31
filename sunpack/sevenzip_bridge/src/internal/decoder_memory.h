#pragma once
#include <stddef.h>

/* A dispatch threshold, never a format/dictionary size limit. Small buffers
   keep the SDK allocator and do not participate in arbitration. */
/* Includes LZ4's legal 4 MiB block buffers (plus checksum/history), while
   leaving the fixed 1 MiB output and smaller IO buffers on the original path.
   LZMA's variable dictionaries use a dedicated 2 MiB entry in LzmaDec.c. */
#define SUNPACK_LARGE_ALLOCATION ((size_t)4 << 20)

#ifdef __cplusplus
extern "C" {
#endif
void *sunpack_memory_current_context(void);
void *sunpack_memory_exchange_context(void *context);
int sunpack_memory_may_start_thread(void *context);
/* Advisory check before launching optional work. Actual buffers are still
   charged at allocation time, including when other jobs race this check. */
int sunpack_memory_can_borrow(size_t size);
size_t sunpack_memory_parallel_budget(void *cpu_context);
size_t sunpack_decoder_cache_share(unsigned streams);
void *sunpack_memory_alloc(size_t size);
/* Refusal must not mark a job for replay when its base workspace can proceed. */
void *sunpack_memory_try_alloc(size_t size);
/* A private, page-aligned address range. Commit only disjoint subranges. */
typedef struct SunpackMemoryReservation {
    void *base;
    void *owner;
    size_t committed;
    size_t borrowed;
} SunpackMemoryReservation;
/* Grow a contiguous prefix. Optional pages cannot consume replay admissions. */
int sunpack_memory_extend(SunpackMemoryReservation *reservation, size_t end, int optional);
/* A history can consume earlier speculative growth. Committed pages remain
   charged to the job even after they stop using the shared staging budget. */
int sunpack_memory_grow_history(SunpackMemoryReservation *reservation, size_t end, size_t extent);
typedef struct SunpackMemoryReservationOps {
    int (*reserve)(SunpackMemoryReservation *reservation, size_t size);
    int (*commit)(SunpackMemoryReservation *reservation, void *address, size_t size);
    void (*release)(SunpackMemoryReservation *reservation);
} SunpackMemoryReservationOps;
extern const SunpackMemoryReservationOps sunpack_memory_reservation_ops;
int sunpack_memory_free(void *address);
size_t sunpack_memory_size(void *address);
void *sunpack_decoder_allocate(void *opaque, size_t size);
void sunpack_decoder_free(void *opaque, void *address);
#ifdef __cplusplus
}

// A decoder or volume buffer owns one stable range, even while a reader
// still uses an earlier prefix. Only the committed pages are charged.
struct SunpackMemoryWindow final : SunpackMemoryReservation {
    SunpackMemoryWindow() noexcept : SunpackMemoryReservation{} {}
    SunpackMemoryWindow(const SunpackMemoryWindow &) = delete;
    SunpackMemoryWindow &operator=(const SunpackMemoryWindow &) = delete;
    ~SunpackMemoryWindow() { release(); }
    void release() noexcept {
        if (base) sunpack_memory_reservation_ops.release(this);
    }
    bool grow(size_t extent, size_t end, bool optional = false) noexcept {
        return end <= extent && (end <= committed ||
            ((base || sunpack_memory_reservation_ops.reserve(this, extent)) &&
             sunpack_memory_extend(this, end, optional)));
    }
};
#endif
