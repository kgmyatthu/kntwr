        push 1
    U count, scratch;
    w.Reset(); eventCount = abiOk = 0; memset(events, 0, sizeof(events));
    r.entry = entryFp; r.downstream = downstreamFp; r.returned = returnFp;
    Check(a.calls == expectedCalls && b.calls == expectedCalls && a.count == 3 && b.count == 3,
        "three actual downstream calls in native order");
    CompareFp(a.downstream, b.downstream, "first-downstream entry full FP state");
            else Check(visits == 800, "calibrate native second-pass observations");