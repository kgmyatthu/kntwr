#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace kntwr_query_identity {
// The clone's legacy fast path reads this slot, then manager+0x1F0.
extern void* volatile manager;
void SetManager(void* value);
// Runtime installs its typed capacity publisher before exposing query entries.
void SetCapacityFailure(void (__cdecl* failure)(uint32_t));
void Stop();
bool FullSerials();

// One bank per native bitmap, independent of which thread currently owns it.
// Borrow once per exclusive host; all borrowers must drain before its destructor.
struct Bank;
Bank& OwnerBank(const uint32_t* native);
void Release(const uint32_t* native);
uint32_t Seen(Bank& bank, uint32_t serial, bool mark);

// Activation-sized, allocation-free query scratch. Slots, not identities, are
// remembered for clearing; every uint32_t identity (including UINT32_MAX) is valid.
class Visited {
public:
    void Prepare(size_t identities);
    bool Mark(uint32_t serial, bool fullSerials);
    void Clear();
    size_t HeapBytes() const;
private:
    std::vector<uint32_t> keys_, touched_;
    std::vector<uint8_t> occupied_;
    size_t count_ = 0;
};
}

// Called only by the high-serial clone splice. The native bitmap/set/clear list
// remains unchanged and continues to delimit the query's lifetime.
extern "C" uint32_t __cdecl kntwr_query_seen(const uint32_t* nativeBitmap, uint32_t fullSerial, uint32_t mark);
