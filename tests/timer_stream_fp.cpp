    kntwr_timer_call_node_v9 nodes[2] = {
        {KNTWR_TIMER_CALL_NODE_NONE, 0xff, 0, 1, 3, 0}, {0, 5, 0, 1, 3, 0}
    };
    s.call_nodes = nodes;
    s.call_node_count = 2;
    __asm { fxsave before }
    const size_t tree_n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    __asm { fxsave after }
    assert(tree_n == KNTWR_TIMER_FRAME_CURRENT_BYTES + 80);
    assert(std::memcmp(before, after, sizeof before) == 0);