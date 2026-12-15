#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cassert>
#include <cstdint>
#include <cstdio>

using probe_fn = std::uint32_t (__cdecl*)();

int main(int argc, char** argv) {
    assert(argc == 2);
    HMODULE runtime = LoadLibraryA(argv[1]);
    assert(runtime);
    const auto probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_site_thunk_probe_v9"));
    assert(probe);
    const std::uint32_t failures = probe();
    if (failures) std::fprintf(stderr, "timer SiteCall/SiteExit fidelity mask=%08x\n", failures);
    assert(failures == 0);
    const auto reentry_probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_reentry_probe_v9"));
    assert(reentry_probe);
    const std::uint32_t reentry_failures = reentry_probe();
    if (reentry_failures) std::fprintf(stderr, "timer rejected reentry preservation mask=%08x\n", reentry_failures);
    assert(reentry_failures == 0);
    const auto stop_probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_stop_publish_probe_v9"));
    assert(stop_probe);
    const std::uint32_t stop_failures = stop_probe();
    if (stop_failures) std::fprintf(stderr, "timer Stop/publish/restart mask=%08x\n", stop_failures);
    assert(stop_failures == 0);
    const auto arithmetic_probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_arithmetic_probe_v9"));
    assert(arithmetic_probe);
    const std::uint32_t arithmetic_failures = arithmetic_probe();
    if (arithmetic_failures) std::fprintf(stderr, "timer arithmetic/clock mask=%08x\n", arithmetic_failures);
    assert(arithmetic_failures == 0);
    const auto route_probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_route_observation_probe_v9"));
    assert(route_probe);
    const std::uint32_t route_failures = route_probe();
    if (route_failures) std::fprintf(stderr, "timer route observation mask=%08x\n", route_failures);
    assert(route_failures == 0);
    const auto worker_probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_worker_publish_probe_v9"));
    assert(worker_probe);
    const std::uint32_t worker_failures = worker_probe();
    if (worker_failures) std::fprintf(stderr, "timer worker publication mask=%08x\n", worker_failures);
    assert(worker_failures == 0);
    const auto tree_probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_call_tree_probe_v9"));
    assert(tree_probe);
    const std::uint32_t tree_failures = tree_probe();
    if (tree_failures) std::fprintf(stderr, "timer call tree nesting/bounds/lifetime/active-thunk FP mask=%08x\n", tree_failures);
    assert(tree_failures == 0);
    FreeLibrary(runtime);
    return 0;
}