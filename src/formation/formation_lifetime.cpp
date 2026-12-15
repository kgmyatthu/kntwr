#include "formation_lifetime.h"

namespace ntw_formation_lifetime {
namespace {
constexpr U none=UINT32_MAX;
U Class(Kind kind) {
    switch(kind) {
    case Kind::Formation:return 0x13211d8;
    case Kind::BaseMember:return 0x1346ff4;
    case Kind::OrdinaryMember:return 0x1333714;
    }
    return 0;
}
}
bool Registry::Bind(Record* storage,U capacity) noexcept {
    if(root_ || ActiveBodies() || Open() || !storage || !capacity || (capacity&(capacity-1))) return false;
    records_=storage;capacity_=capacity;
    ClearRecords();
    return true;
}
void Registry::ClearRecords() noexcept {
    for(U i=0;i<capacity_;++i) {
        records_[i]={};
        records_[i].next=i+1<capacity_?i+1:none;
    }
    freeHead_=0;
}
void Registry::Close(Refusal reason) noexcept {
    if(reason==Refusal::None) reason=Refusal::Closed;
    auto open=Refusal::None;
    reason_.compare_exchange_strong(open,reason,std::memory_order_acq_rel);
}
bool Registry::Owned(U owner) noexcept {
    if(!owner || owner!=owner_) { Close(Refusal::Owner);return false; }
    return true;
}
bool Registry::BeginEpoch(U root,U owner) noexcept {
    if(!records_ || !root || !owner || root_ || ActiveBodies()) { Close(Refusal::EpochOrder);return false; }
    if(epoch_==UINT32_MAX) { reason_.store(Refusal::EpochOverflow,std::memory_order_release);return false; }
    ++epoch_;root_=root;owner_=owner;
    ClearRecords();
    reason_.store(Refusal::None,std::memory_order_release);
    return true;
}
bool Registry::CloseEpoch(U root,U owner) noexcept {
    if(!Owned(owner)) return false;
    if(!root_ || root!=root_) { Close(Refusal::EpochOrder);return false; }
    Close();return true;
}
bool Registry::EndEpoch(U root,U owner) noexcept {
    if(!Owned(owner) || !root_ || root!=root_ || Open() || ActiveBodies()) return false;
    root_=0;return true;
}
bool Registry::SetHighWater(U epoch,U births) noexcept {
    if(root_ || ActiveBodies() || Open() || epoch<epoch_ || births<births_) return false;
    epoch_=epoch;births_=births;return true;
}
U Registry::Find(U address,bool insert) noexcept {
    if(!address || !capacity_) return none;
    const U bucket=((address>>3)*2654435761u)&(capacity_-1);
    ++counts_.probes;
    for(U slot=records_[bucket].bucketHead;slot!=none;slot=records_[slot].next) {
        ++counts_.probes;
        if(records_[slot].address==address) return slot;
    }
    if(!insert || freeHead_==none) return none;
    const U slot=freeHead_;
    freeHead_=records_[slot].next;
    records_[slot].next=records_[bucket].bucketHead;
    records_[bucket].bucketHead=slot;
    return slot;
}
bool Registry::Matches(Token token) const noexcept {
    return token.slot<capacity_ && token.id.birth && token.id.epoch==epoch_ &&
        records_[token.slot].id==token.id && records_[token.slot].kind==token.kind;
}
Token Registry::Begin(U address,Kind kind,U owner) noexcept {
    if(!Owned(owner)) return {};
    ++counts_.entries;
    if(!Open() || !root_) { ++counts_.refused;return {}; }
    if(ActiveBodies()) { ++counts_.refused;Close(Refusal::Reentry);return {}; }
    if(!address || !Class(kind)) { ++counts_.refused;Close(Refusal::Authentication);return {}; }
    if(births_==UINT32_MAX) { ++counts_.refused;Close(Refusal::BirthOverflow);return {}; }
    const Id id{++births_,epoch_}; // Burn on entry, including failed admission below.
    const U slot=Find(address,true);
    if(slot==none) { ++counts_.refused;Close(Refusal::Capacity);return {}; }
    auto& r=records_[slot];
    if(r.address==address && r.phase!=Phase::Unknown) {
        r.phase=Phase::Poisoned;++counts_.refused;Close(Refusal::Contradiction);return {};
    }
    r={address,0,0,id,kind,Phase::Pending,r.bucketHead,r.next};++pending_;
    return {slot,id,kind};
}
bool Registry::Complete(Token token,U serial,U classTag,U owner) noexcept {
    if(!Owned(owner)) return false;
    if(!Matches(token) || records_[token.slot].phase!=Phase::Pending) {
        ++counts_.refused;Close(Refusal::Contradiction);return false;
    }
    auto& r=records_[token.slot];
    --pending_;
    r.nativeSerial=serial;r.classTag=classTag;
    if(!Open() || classTag!=Class(r.kind)) {
        r.phase=Phase::Poisoned;++counts_.refused;Close(Refusal::Authentication);return false;
    }
    r.phase=Phase::Live;++counts_.completions;return true;
}
void Registry::Abort(Token token,U owner) noexcept {
    if(!Owned(owner)) return;
    ++counts_.aborts;
    if(Matches(token) && records_[token.slot].phase==Phase::Pending) {
        records_[token.slot].phase=Phase::Poisoned;--pending_;
    }
    else if(Matches(token) && records_[token.slot].phase==Phase::Retiring) {
        records_[token.slot].phase=Phase::Poisoned;--retiring_;
    }
    Close(Refusal::Abort);
}
Token Registry::Retire(U address,U owner) noexcept {
    if(!Owned(owner)) return {};
    const U slot=Find(address,false);
    if(slot==none) { ++counts_.unknown;return {}; }
    auto& r=records_[slot];
    if(r.phase==Phase::Unknown || r.phase==Phase::Retiring) return {slot,r.id,r.kind};
    if(r.phase==Phase::Pending) { --pending_;Close(Refusal::Abort); }
    r.phase=Phase::Retiring;++retiring_;++counts_.retirements;
    return {slot,r.id,r.kind};
}
bool Registry::Retired(Token token,U owner) noexcept {
    if(!Owned(owner) || !Matches(token)) return false;
    auto& r=records_[token.slot];
    if(r.phase==Phase::Unknown) return true;
    if(r.phase!=Phase::Retiring) { Close(Refusal::Contradiction);return false; }
    const U bucket=((r.address>>3)*2654435761u)&(capacity_-1);
    U* link=&records_[bucket].bucketHead;
    ++counts_.probes;
    while(*link!=token.slot) {
        ++counts_.probes;
        link=&records_[*link].next;
    }
    *link=r.next;
    r.address=0;r.phase=Phase::Unknown;r.next=freeHead_;freeHead_=token.slot;
    --retiring_;return true;
}
bool Registry::Lookup(U address,Kind kind,U serial,U classTag,U owner,Token& out) noexcept {
    if(!Owned(owner)) return false;
    ++counts_.lookups;
    if(!Open()) { ++counts_.refused;return false; }
    const U slot=Find(address,false);
    if(slot==none) { ++counts_.unknown;++counts_.refused;return false; }
    const auto& r=records_[slot];
    if(r.phase!=Phase::Live || r.id.epoch!=epoch_ || r.kind!=kind) { ++counts_.refused;return false; }
    if(r.nativeSerial!=serial || r.classTag!=classTag || classTag!=Class(kind)) {
        ++counts_.refused;Close(Refusal::Authentication);return false;
    }
    out={slot,r.id,r.kind};return true;
}
bool Registry::Current(Token token,U owner) noexcept {
    if(!Owned(owner)) return false;
    ++counts_.lookups;
    if(!Open() || !Matches(token) || records_[token.slot].phase!=Phase::Live) { ++counts_.refused;return false; }
    return true;
}
bool CurrentLease(Registry& registry,const Token* tokens,U count,U owner) noexcept {
    if(!tokens || !count) return false;
    for(U i=0;i<count;++i) if(!registry.Current(tokens[i],owner)) return false;
    return true;
}
std::uint64_t Registry::Digest() const noexcept {
    auto mix=[](std::uint64_t h,U value) {
        for(unsigned i=0;i<4;++i) { h=(h^(value&255))*1099511628211ull;value>>=8; }
        return h;
    };
    std::uint64_t h=14695981039346656037ull,setSum=0,setXor=0;
    h=mix(h,capacity_);h=mix(h,epoch_);h=mix(h,births_);h=mix(h,root_?1u:0u);
    h=mix(h,pending_);h=mix(h,retiring_);h=mix(h,static_cast<U>(Reason()));
    for(U i=0;i<capacity_;++i) {
        const auto& r=records_[i];
        if(!r.address || r.phase==Phase::Unknown) continue;
        auto row=mix(14695981039346656037ull,r.id.birth);
        row=mix(row,r.id.epoch);row=mix(row,r.nativeSerial);row=mix(row,r.classTag);
        row=mix(row,static_cast<U>(r.kind));row=mix(row,static_cast<U>(r.phase));
        setSum+=row;setXor^=row;
    }
    h=mix(h,static_cast<U>(setSum));h=mix(h,static_cast<U>(setSum>>32));
    h=mix(h,static_cast<U>(setXor));return mix(h,static_cast<U>(setXor>>32));
}
} // namespace ntw_formation_lifetime
