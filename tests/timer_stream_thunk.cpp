    const auto tree_probe = reinterpret_cast<probe_fn>(GetProcAddress(runtime, "kntwr_timer_call_tree_probe_v9"));
    assert(tree_probe);
    const std::uint32_t tree_failures = tree_probe();
    if (tree_failures) std::fprintf(stderr, "timer call tree nesting/bounds/lifetime/active-thunk FP mask=%08x\n", tree_failures);
    assert(tree_failures == 0);