#pragma once
#include <stdint.h>

namespace kntwr_exclusion_identity {
struct CloneSite { uint32_t address, source_va; };
using Failure = void (__cdecl*)(uint32_t detail);
// Prebattle only. Large-battle mode changes every pinned original/generated producer together.
// Normal mode validates the identical sites but leaves stock numeric/serialized NONE unchanged.
bool Install(uint32_t imageBase, const CloneSite* sites, uint32_t count, bool largeBattle);
void SetFailure(Failure failure);
// First large-mode admission requires a pristine manager (stock 7EB4EC initializes nextserial to zero);
// normal mode may attach to an existing low-domain world. Owned-world admission is idempotent.
bool SetWorld(uint32_t manager);
bool BeforeCreation(uint32_t manager);
void __cdecl CheckBeforeCreation(uint32_t manager);
bool FullSchema();
uint32_t LastError();
// A large-mode world cannot detach, even in its early low-serial prefix. Destruction is required.
bool Restore(bool worldDestroyed = false);
}
