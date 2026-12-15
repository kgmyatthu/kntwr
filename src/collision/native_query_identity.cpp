#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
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
    Bank* threadNext;
    Bank* allNext;
    const uint32_t* native;
    Page* pages;
};
namespace {
constexpr uint32_t bankBucketCount = 256;
SRWLOCK allocationLock = SRWLOCK_INIT;
Bank* allBanks = nullptr;
volatile LONG generation = 1;
// Fixed 1 KiB per thread on x86; bucket chains have no population limit.
__declspec(thread) Bank* threadBankBuckets[bankBucketCount] = {};
__declspec(thread) LONG threadGeneration = 0;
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
uint32_t BankBucket(const uint32_t* native) {
    const uint32_t key = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(native));
    return (key * 2654435761u) >> 24;
}
}
Bank& OwnerBank(const uint32_t* native) {
    const LONG current = InterlockedCompareExchange(&generation, 0, 0);
    if (threadGeneration != current) {
        std::memset(threadBankBuckets, 0, sizeof(threadBankBuckets));
        threadGeneration = current;
    }
    Bank*& head = threadBankBuckets[BankBucket(native)];
    for (Bank* b = head; b; b = b->threadNext) if (b->native == native) return *b;
    auto* b = static_cast<Bank*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Bank)));
    if (!b) Exhausted();
    b->native = native;
    b->pages = NewPage(0);
    // If the creation counter crossed 65536 inside this query, existing native
    // bits belong to serials in page zero. Do not forget these earlier visits.
    std::memcpy(b->pages->bits, native, sizeof(b->pages->bits));
    b->threadNext = head;
    head = b;
    AcquireSRWLockExclusive(&allocationLock);
    b->allNext = allBanks;
    allBanks = b;
    ReleaseSRWLockExclusive(&allocationLock);
    return *b;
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
    AcquireSRWLockExclusive(&allocationLock);
    while (allBanks) {
        Bank* b = allBanks; allBanks = b->allNext;
        while (b->pages) { Page* p = b->pages; b->pages = p->next; HeapFree(GetProcessHeap(), 0, p); }
        HeapFree(GetProcessHeap(), 0, b);
    }
    InterlockedIncrement(&generation);
    ReleaseSRWLockExclusive(&allocationLock);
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
    // Stock 542AA0 clears the low bit through its u16 touched list. Its first
    // subsequent zero-bit visit starts a fresh lifetime for ALL high pages of
    // that low identity. This also handles nested queries using distinct banks,
    // bank reuse across battles, and queries that return before any hit.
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
