#ifndef KNTWR_POOL_OBSERVER_H
#define KNTWR_POOL_OBSERVER_H

#include <stdint.h>
#include "native_worker_dispatch.h"

/* Optional runtime diagnostic sink. Standalone module oracles need no runtime
   dependency. Register body names during module setup, never in a chunk body. */
namespace kntwr_pool_observer {
using NameSink = void (*)(uint32_t body, const char* label);
inline NameSink& Sink() { static NameSink sink = nullptr; return sink; }
using PoolSink = void (*)(ntw_pool* pool, bool starting);
inline PoolSink& Pools() { static PoolSink sink = nullptr; return sink; }
/* Attach after initialization; detach after all dispatch owners drain. */
inline void Pool(ntw_pool* pool, bool starting) {
    if (Pools()) Pools()(pool, starting);
}
inline void Name(uint32_t body, const char* label) {
    if (Sink()) Sink()(body, label);
}
template<class Body> inline void Name(Body body, const char* label) {
    Name(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(body)), label);
}
}

#endif
