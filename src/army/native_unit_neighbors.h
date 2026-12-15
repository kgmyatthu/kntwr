#pragma once
#include <stdint.h>

namespace kntwr_unit_neighbors {
// Monitor-owned, before any entry is published and after all entries drain.
uint32_t ReservationBytes();
uint32_t StorageBytes();
bool Start();
bool HasOwners();
bool Stop(); // refuses to discard a live owner's list

// 0: lookup/adopt; 1: replace in place; 2: constructor/destructor reset.
// The owner lifetime protects returned pointers, just as for the inline list.
// Null means refusal before publication. The reset result is not a list.
uint32_t* __cdecl Retain(uint32_t owner, uint32_t* source, uint32_t operation);
}
