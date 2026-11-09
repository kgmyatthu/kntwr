// Opt-in deferred asynchronous tick join. The pure order queue is shared with the stock-image oracle.
#ifndef KNTWR_DEFERRED_JOIN_H
#define KNTWR_DEFERRED_JOIN_H

#include <stddef.h>
#include <stdint.h>

namespace kntwr_deferred_join {

constexpr uint32_t kGateSite = 0x5f9440u;
constexpr uint32_t kSpawnGuardSite = 0x5ee092u;
constexpr uint32_t kRecordStride = 0x5004u;
constexpr uint32_t kRecordPayload = 0x5000u;
constexpr uint32_t kFrameRecordsOffset = 4u;
constexpr uint32_t kFrameCountOffset = 0x28024u;
constexpr uint32_t kFrameCapacity = 8u;
constexpr uint32_t kForcedJoinDepth = 32u;
constexpr uint32_t kWords = 16u;

// A patch always exchanges eight bytes atomically; span is the number of complete displaced instructions.
struct Patch {
    uint8_t stock[8];
    uint8_t bytes[8];
    uint32_t span;
};

// Dynamically owned FIFO of native 0x5004-byte order records. Only the gate thread calls these methods.
class OrderQueue {
public:
    OrderQueue() = default;
    ~OrderQueue();
    OrderQueue(const OrderQueue&) = delete;
    OrderQueue& operator=(const OrderQueue&) = delete;

    bool Stash(const void* frame);
    size_t Prepend(void* frame);
    void CommitPrepend(size_t count);
    void Clear();
    size_t Size() const { return size_; }

    bool ShouldSkip(bool enabled, bool asynchronous, bool pending, bool inFlight, bool armed) const {
        return enabled && asynchronous && pending && inFlight && !armed && !forced_;
    }
    bool ForcedJoin() const { return forced_; }

private:
    struct Node;
    Node* head_ = nullptr;
    Node* tail_ = nullptr;
    size_t size_ = 0;
    size_t prepared_ = 0;
    bool forced_ = false;
};

// Disabled patches are byte-identical to stock. Enabled patches target this module's naked routes.
void BuildPatches(uint32_t imageBase, bool enabled, Patch& gate, Patch& spawn);

bool Install(uint32_t imageBase);
bool Remove();
void ResetRow();
void Snapshot(volatile uint32_t* words);

} // namespace kntwr_deferred_join
#endif
