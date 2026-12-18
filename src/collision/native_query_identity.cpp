#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <atomic>
#include <cstring>
#include <limits>
#include <stdexcept>
#include "native_query_identity.h"

namespace kntwr_query_identity {
void* volatile manager = nullptr;
struct Page {
    Page* next;
    uint32_t high;
    uint32_t bits[2048];
};
struct Bank {
    Bank* next;
    const uint32_t* native;
    Page* pages;
};
namespace {
// Clone splices also resolve their bitmap here, once per native visit. Keep
// the common hit an acquire load into stable storage, not a lock per visit.
// Only the bitmap's exclusive owner mutates its pages or retires that key.
struct Bucket {
    std::atomic<const uint32_t*> key;
    Bank first;
    SRWLOCK lock;
};
Bucket buckets[2048]{};
void (__cdecl* volatile capacityFailure)(uint32_t) = nullptr;

[[noreturn]] void Exhausted() {
    // Returning a low-u16 answer would silently omit real hits. Publish through
    // the runtime before its nonreturning terminal path; standalone oracles use
    // the same typed exception if no runtime publisher is installed.
    constexpr uint32_t detail = 0xCA160001u;
    if (auto failure = capacityFailure) failure(detail);
    EXCEPTION_RECORD record{};
    record.ExceptionCode = 0xE0421200u;
    record.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    record.NumberParameters = 1;
    record.ExceptionInformation[0] = detail;
    RaiseFailFastException(&record, nullptr, 0);
    __assume(0);
}
Page* NewPage(uint32_t high) {
    auto* p = static_cast<Page*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Page)));
    if (!p) Exhausted();
    p->high = high;
    return p;
}
Bucket& BankBucket(const uint32_t* native) {
    const uint32_t key = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(native));
    return buckets[(key * 2654435761u) >> 21];
}
void FreePages(Bank& bank) {
    while (bank.pages) {
        Page* p = bank.pages;
        bank.pages = p->next;
        HeapFree(GetProcessHeap(), 0, p);
    }
    bank.native = nullptr;
}
Bank& Lookup(Bucket& bucket, const uint32_t* native) {
    AcquireSRWLockExclusive(&bucket.lock);
    Page* page = nullptr;
    __try {
        for (Bank* b = &bucket.first; b; b = b->next)
            if (b->native == native) return *b;
        // At the creation counter transition, all preexisting native bits
        // belong to page zero. Seed only once, never on an owner handoff.
        page = NewPage(0);
        std::memcpy(page->bits, native, sizeof(page->bits));
        Bank* b = &bucket.first;
        if (b->native) {
            b = static_cast<Bank*>(HeapAlloc(GetProcessHeap(), 0, sizeof(Bank)));
            if (!b) Exhausted();
            b->next = bucket.first.next;
            bucket.first.next = b;
        }
        b->native = native;
        b->pages = page;
        page = nullptr;
        if (b == &bucket.first) bucket.key.store(native, std::memory_order_release);
        return *b;
    } __finally {
        if (page) HeapFree(GetProcessHeap(), 0, page);
        ReleaseSRWLockExclusive(&bucket.lock);
    }
}
}
Bank& OwnerBank(const uint32_t* native) {
    Bucket& bucket = BankBucket(native);
    if (bucket.key.load(std::memory_order_acquire) == native) return bucket.first;
    return Lookup(bucket, native);
}
void Release(const uint32_t* native) {
    Bucket& bucket = BankBucket(native);
    AcquireSRWLockExclusive(&bucket.lock);
    if (bucket.first.native == native) {
        bucket.key.store(nullptr, std::memory_order_release);
        FreePages(bucket.first);
    } else {
        Bank** link = &bucket.first.next;
        while (*link && (*link)->native != native) link = &(*link)->next;
        if (Bank* b = *link) {
            *link = b->next;
            FreePages(*b);
            HeapFree(GetProcessHeap(), 0, b);
        }
    }
    ReleaseSRWLockExclusive(&bucket.lock);
}
void SetManager(void* value) {
    InterlockedExchangePointer(&manager, value);
}
void SetCapacityFailure(void (__cdecl* failure)(uint32_t)) {
    capacityFailure = failure;
}
bool FullSerials() {
    const auto* p = static_cast<const uint8_t*>(InterlockedCompareExchangePointer(&manager, nullptr, nullptr));
    return p && *reinterpret_cast<const uint32_t*>(p + 0x1F0) > 65536u;
}
void Stop() {
    // Runtime calls only after owner/AI workers have quiesced.
    SetManager(nullptr);
    for (Bucket& bucket : buckets) {
        bucket.key.store(nullptr, std::memory_order_relaxed);
        FreePages(bucket.first);
        while (Bank* b = bucket.first.next) {
            bucket.first.next = b->next;
            FreePages(*b);
            HeapFree(GetProcessHeap(), 0, b);
        }
    }
}
void Visited::Prepare(size_t identities) {
    if (identities > (std::numeric_limits<uint32_t>::max)() / 2u) throw std::length_error("query identity capacity");
    size_t slots = 1;
    while (slots < identities * 2u) slots <<= 1;
    std::vector<uint32_t>(slots).swap(keys_);
    std::vector<uint8_t>(slots).swap(occupied_);
    std::vector<uint32_t>(identities).swap(touched_);
    count_ = 0;
}
bool Visited::Mark(uint32_t serial, bool fullSerials) {
    if (!fullSerials) serial &= 0xFFFFu;
    if (keys_.empty()) Exhausted();
    const size_t mask = keys_.size() - 1u;
    size_t slot = (serial * 2654435761u) & mask;
    while (occupied_[slot]) {
        if (keys_[slot] == serial) return false;
        slot = (slot + 1u) & mask;
    }
    if (count_ == touched_.size()) Exhausted();
    keys_[slot] = serial;
    occupied_[slot] = 1;
    touched_[count_++] = static_cast<uint32_t>(slot);
    return true;
}
void Visited::Clear() {
    for (size_t i = 0; i < count_; ++i) occupied_[touched_[i]] = 0;
    count_ = 0;
}
size_t Visited::HeapBytes() const {
    return (keys_.capacity() + touched_.capacity()) * sizeof(uint32_t) + occupied_.capacity();
}
uint32_t Seen(Bank& bank, uint32_t serial, bool mark) {
    const uint32_t* native = bank.native;
    const uint32_t word = (serial & 0xFFFFu) >> 5;
    const uint32_t bit = 1u << (serial & 31u);
    // 542AA0 clears words using its u16 touched list. The first subsequent
    // zero-bit visit resets this low identity on ALL pages, on any owner.
    if (!(native[word] & bit))
        for (Page* p = bank.pages; p; p = p->next) p->bits[word] &= ~bit;
    const uint32_t high = serial >> 16;
    Page* page = bank.pages;
    while (page && page->high != high) page = page->next;
    if (!page) { page = NewPage(high); page->next = bank.pages; bank.pages = page; }
    const bool seen = (page->bits[word] & bit) != 0;
    if (mark) page->bits[word] |= bit;
    return seen ? 1u : 0u;
}
}
extern "C" uint32_t __cdecl kntwr_query_seen(const uint32_t* nativeBitmap, uint32_t fullSerial, uint32_t mark) {
    return kntwr_query_identity::Seen(kntwr_query_identity::OwnerBank(nativeBitmap), fullSerial, mark != 0);
}
