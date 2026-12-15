#pragma once
#include "formation_lifetime.h"
#include "persistent_formation_plan.h"

namespace ntw_formation_lifetime::native {
struct Binding {
    U imageBase=0;
    U creationClone=0,cloneAllocation=0,cloneBytes=0;
    const volatile U* queryDepth=nullptr;
};
// Offline callable adapters only: this module installs NO runtime hook or epoch subscriber.
// Clone must come from the existing authenticated production builder, with original guards intact.
// Bind before publishing callable gates, on the registry owner, with a pristine native image.
// Target image/clone storage outlives all gate references, including stopped late calls.
bool Start(Registry&,const Binding&) noexcept;
// Close first; false means callbacks/depth still hold the registry lease. Never free on false.
// Reentrant/foreign Stop refuses. Successful Stop detaches registry storage, not native targets.
bool Stop() noexcept;
U ActiveCalls() noexcept;
void* __fastcall FormationConstruct(void*,void*,const void* arguments);
void __fastcall FormationDestroy(void*,void*);
U __fastcall BaseMemberConstruct(void*,void*,U,U,U,U,U,U,U);
U __fastcall PrivateBaseMemberConstruct(void*,void*,U,U,U,U,U,U,U);
void __fastcall BaseMemberDestroy(void*,void*);
struct IdentitySnapshot { Id formation; U members=0,epoch=0; };
// Complete ordinary request identity ONLY. Base-member birth evidence is intentionally insufficient.
// Members and lease storage are scratch; output assigned only on success. Command/layout absent.
bool CaptureIdentity(Registry&,U imageDelta,U formation,U owner,
    ntw_formation_plan::Id* members,Token* lease,U capacity,IdentitySnapshot&) noexcept;
bool ValidatePlan(Registry&,const Token* lease,U count,U owner,
    ntw_formation_plan::State&,ntw_formation_plan::Scratch&) noexcept;
} // namespace ntw_formation_lifetime::native
