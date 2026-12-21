#ifndef KNTWR_CLONES_H
#define KNTWR_CLONES_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Build-time metadata describes only this pinned image. No disassembler or
   Python runs inside the game. All source bytes are read from the validated
   live image, never from an embedded replacement executable. */
enum kntwr_binding {
    KNTWR_BIND_TICK_ENTRY,      /* TASK's call of the original tick 0x57DF40: guard that reaches CLONE_TICK or the original */
    KNTWR_BIND_BAL_MANAGER,     /* TICK's call of the original 0x6F6BC0: guard choosing CLONE_BAL_MANAGER or the original */
    KNTWR_BIND_FORM_MANAGER, KNTWR_BIND_FORM_ASSIGN,
    KNTWR_BIND_BAL_STAGE, KNTWR_BIND_BAL_STEP, KNTWR_BIND_BAL_JOB,
    KNTWR_BIND_QUERY_GATHER, KNTWR_BIND_QUERY_UNIT, KNTWR_BIND_QUERY,
    KNTWR_BIND_BATCH_APPEND, KNTWR_BIND_BATCH_FLUSH,
    KNTWR_BIND_PATH_HOOK,       /* TICK's call at 0x57DFEA of the original scheduler 0x81A2C0: npr_scheduler_hook (fastcall, ecx = pf) */
    KNTWR_BIND_PATH_SOLVE,      /* PATH_STEPPER's call at 0x8101F5 of the original solver 0x8026F0: npr_solve (callee pops 0x14) */
    /* Inclusive ACTIVE (0..15), ARMY (16..20), AIPASS (21..24), ARMIES (25) and AICTRL (26..39) sites; see kntwr_runtime.h. */
    KNTWR_BIND_SITE_CALL_0, KNTWR_BIND_SITE_CALL_1, KNTWR_BIND_SITE_CALL_2, KNTWR_BIND_SITE_CALL_3,
    KNTWR_BIND_SITE_CALL_4, KNTWR_BIND_SITE_CALL_5, KNTWR_BIND_SITE_CALL_6, KNTWR_BIND_SITE_CALL_7,
    KNTWR_BIND_SITE_CALL_8, KNTWR_BIND_SITE_CALL_9, KNTWR_BIND_SITE_CALL_10, KNTWR_BIND_SITE_CALL_11,
    KNTWR_BIND_SITE_CALL_12, KNTWR_BIND_SITE_CALL_13, KNTWR_BIND_SITE_CALL_14, KNTWR_BIND_SITE_CALL_15,
    KNTWR_BIND_SITE_CALL_16, KNTWR_BIND_SITE_CALL_17, KNTWR_BIND_SITE_CALL_18, KNTWR_BIND_SITE_CALL_19,
    KNTWR_BIND_SITE_CALL_20, KNTWR_BIND_SITE_CALL_21, KNTWR_BIND_SITE_CALL_22, KNTWR_BIND_SITE_CALL_23,
    KNTWR_BIND_SITE_CALL_24, KNTWR_BIND_SITE_CALL_25, KNTWR_BIND_SITE_CALL_26, KNTWR_BIND_SITE_CALL_27,
    KNTWR_BIND_SITE_CALL_28, KNTWR_BIND_SITE_CALL_29, KNTWR_BIND_SITE_CALL_30, KNTWR_BIND_SITE_CALL_31,
    KNTWR_BIND_SITE_CALL_32, KNTWR_BIND_SITE_CALL_33, KNTWR_BIND_SITE_CALL_34, KNTWR_BIND_SITE_CALL_35,
    KNTWR_BIND_SITE_CALL_36, KNTWR_BIND_SITE_CALL_37, KNTWR_BIND_SITE_CALL_38, KNTWR_BIND_SITE_CALL_39,
    KNTWR_BIND_SITE_CALL_40, KNTWR_BIND_SITE_CALL_41, KNTWR_BIND_SITE_CALL_42, KNTWR_BIND_SITE_CALL_43,
    KNTWR_BIND_SITE_CALL_44, KNTWR_BIND_SITE_CALL_45,
    /* Brain profiling (KNTWR_BRAIN): class entry (46..50), wrapper callee (51..64) and brain-callee (65..94) sites; see kntwr_runtime.h. */
    KNTWR_BIND_SITE_CALL_46, KNTWR_BIND_SITE_CALL_47, KNTWR_BIND_SITE_CALL_48, KNTWR_BIND_SITE_CALL_49,
    KNTWR_BIND_SITE_CALL_50, KNTWR_BIND_SITE_CALL_51, KNTWR_BIND_SITE_CALL_52, KNTWR_BIND_SITE_CALL_53,
    KNTWR_BIND_SITE_CALL_54, KNTWR_BIND_SITE_CALL_55, KNTWR_BIND_SITE_CALL_56, KNTWR_BIND_SITE_CALL_57,
    KNTWR_BIND_SITE_CALL_58, KNTWR_BIND_SITE_CALL_59, KNTWR_BIND_SITE_CALL_60, KNTWR_BIND_SITE_CALL_61,
    KNTWR_BIND_SITE_CALL_62, KNTWR_BIND_SITE_CALL_63, KNTWR_BIND_SITE_CALL_64, KNTWR_BIND_SITE_CALL_65,
    KNTWR_BIND_SITE_CALL_66, KNTWR_BIND_SITE_CALL_67, KNTWR_BIND_SITE_CALL_68, KNTWR_BIND_SITE_CALL_69,
    KNTWR_BIND_SITE_CALL_70, KNTWR_BIND_SITE_CALL_71, KNTWR_BIND_SITE_CALL_72, KNTWR_BIND_SITE_CALL_73,
    KNTWR_BIND_SITE_CALL_74, KNTWR_BIND_SITE_CALL_75, KNTWR_BIND_SITE_CALL_76, KNTWR_BIND_SITE_CALL_77,
    KNTWR_BIND_SITE_CALL_78, KNTWR_BIND_SITE_CALL_79, KNTWR_BIND_SITE_CALL_80, KNTWR_BIND_SITE_CALL_81,
    KNTWR_BIND_SITE_CALL_82, KNTWR_BIND_SITE_CALL_83, KNTWR_BIND_SITE_CALL_84, KNTWR_BIND_SITE_CALL_85,
    KNTWR_BIND_SITE_CALL_86, KNTWR_BIND_SITE_CALL_87, KNTWR_BIND_SITE_CALL_88, KNTWR_BIND_SITE_CALL_89,
    KNTWR_BIND_SITE_CALL_90, KNTWR_BIND_SITE_CALL_91, KNTWR_BIND_SITE_CALL_92, KNTWR_BIND_SITE_CALL_93,
    KNTWR_BIND_SITE_CALL_94,
    /* ARMY_UPDATE (0x580390): every direct call, sites 95..105. */
    KNTWR_BIND_SITE_CALL_95, KNTWR_BIND_SITE_CALL_96, KNTWR_BIND_SITE_CALL_97, KNTWR_BIND_SITE_CALL_98,
    KNTWR_BIND_SITE_CALL_99, KNTWR_BIND_SITE_CALL_100, KNTWR_BIND_SITE_CALL_101, KNTWR_BIND_SITE_CALL_102,
    KNTWR_BIND_SITE_CALL_103, KNTWR_BIND_SITE_CALL_104, KNTWR_BIND_SITE_CALL_105,
    /* unsigned __fastcall VisualLoop(void *self): ECX=this, EDX ignored, no stack args; preserves nonvolatiles.
       Returns the last first-loop item's original status byte (zero-extended) for the entry's 0x708870 tail. */
    KNTWR_BIND_VISUAL_LOOP,
    /* LOCO is one owner participant. Bind scratch before emission; Start explicitly constructs headers/backing.
       14543B4: 20 bytes [vptr,0,capacity,count,data]; 15A1888/15A189C: 16 bytes [0,capacity,count,data].
       Every interior operand is rebased. Guard bindings are private too, although warm clones remove all TLS/init.
       Native backing uses 444B40(count,ignored), freed with FF7EF0; element destructor 444B60 is pinned RET. */
    KNTWR_BIND_LOCO_SCRATCH_14543B4, KNTWR_BIND_LOCO_SCRATCH_15A1888, KNTWR_BIND_LOCO_SCRATCH_15A189C,
    KNTWR_BIND_LOCO_GUARD_15A1884, KNTWR_BIND_LOCO_GUARD_15A1898, KNTWR_BIND_LOCO_GUARD_15A18AC,
    /* Naked transparent owner-service forwarding thunks: preserve original registers/flags/FP and stack ABI.
       Four grid services: ECX=agent, no stack args, RET.
       801140: ECX=agent, (scratch triplet*, swept AABB*, mode), RET 12.
       80F290: ECX=agent, (scratch triplet*, swept AABB*), RET 8, AL result.
       81AE40: ECX=agent, (scratch triplet*), RET 4. 814AA0: ECX=agent+F4, RET, AL result.
       The triplet contains pointers to the three headers above; helpers stay synchronous on the owner. */
    KNTWR_BIND_LOCO_SERVICE_811ED0, KNTWR_BIND_LOCO_SERVICE_811D50,
    KNTWR_BIND_LOCO_SERVICE_7EFDD0, KNTWR_BIND_LOCO_SERVICE_7EFA80,
    KNTWR_BIND_LOCO_SERVICE_801140, KNTWR_BIND_LOCO_SERVICE_80F290,
    KNTWR_BIND_LOCO_SERVICE_81AE40, KNTWR_BIND_LOCO_SERVICE_814AA0,
    KNTWR_BIND_LOCO_STAGE_GATHER, /* selector call 62A2F8 -> owner 7FC120; starts staging interval */
    KNTWR_BIND_LOCO_STAGE_RESET,  /* selector tail jump 62A30D -> owner 7F7140; ends interval after return */
    /* Controller reuse family (src/ai/kntwr_ai_ctrl_batch.h, clones AI_CTRL_REBUILD/ASSIGN/SCORER).
       REFRESH 749135 (`mov eax,[ecx]; call [eax+30]`, ECX=N, plain return): ends an open batch, performs the native refresh, begins
       a batch (P=EBX, N, C=P+68). SCORER 7491A6 (`mov edx,[eax+18]; lea eax,[ebx+68]; push eax; push esi; call edx`; the rewrite
       keeps lea/pushes, the gate loads the slot itself): exact 7B1270 slot -> scorer clone, any other slot ends the batch and runs
       native, RET 8. BATCH_ASSIGN: inserted before the 7CF3F0 call, preserves EAX/ECX/EDX. BATCH_EXIT: inserted at the function exit,
       cdecl void. HISTOGRAM 7B12BC (call 749D90, ECX=out[7], stack C+filter, RET 8). IDENTITY 7B1484 / POINT_DISTANCE 7B1497..7B14DB:
       geometry gates (src/ai/kntwr_ai_ctrl_geometry.h). */
    KNTWR_BIND_AI_CTRL_REFRESH, KNTWR_BIND_AI_CTRL_SCORER, KNTWR_BIND_AI_CTRL_BATCH_ASSIGN, KNTWR_BIND_AI_CTRL_BATCH_EXIT,
    KNTWR_BIND_AI_CTRL_HISTOGRAM, KNTWR_BIND_AI_CTRL_IDENTITY, KNTWR_BIND_AI_CTRL_POINT_DISTANCE,
    KNTWR_BIND_PS_POLY, /* PS_WALK 7F1E5A -> 80DCF0: fastcall ECX=shape, stack polygon, ret 4 */
    KNTWR_BIND_ARMY_PREP, /* ARMY_UNIT 581FFB -> 57F070: choose bounds-aware or native preparation */
    /* --army-solver-* (appended; src/army/native_army_solver.h): SOLVER_ASSIGN replaces 555CEB's call of 18F0A00 in CLONE_SOLVER_555CA0
       (thiscall ECX = F, four stack arguments, ret 0x10: records F and [F+18], forwards to CLONE_SOLVER_18F0A00). SOLVER_SOLVE replaces
       18F12AA's call of the slot solver 502770 in CLONE_SOLVER_18F1200 (thiscall ECX = ctx, four stack arguments, ret 0x10, AL/EAX result).
       SOLVER_SHIM replaces 53765A's call of the .aistbl trampoline 18F0D00 in CLONE_SOLVER_5373F0 (same ABI as 502770): naked, replays the
       trampoline's suppression test against the SOLVER_18F0A00 clone's return address, else tail-jumps to SOLVER_SOLVE. */
    KNTWR_BIND_SOLVER_ASSIGN, KNTWR_BIND_SOLVER_SOLVE, KNTWR_BIND_SOLVER_SHIM,
    /* --brain-retarget-jitter / --brain-target-cull (appended; src/brain/kntwr_retarget_jitter.h): RJ_TRACKER_TICK replaces CLONE_STEP_676FD0's call 6775C4 of the
       combat node's tracker tick 6671A0 (thiscall ECX = tracker (node+0x48), one stack argument = the agent, ret 4, EAX = target agent or 0): the host mirror. */
    KNTWR_BIND_RJ_TRACKER_TICK,
    /* --mounted-officer (appended; src/army/kntwr_mounted_officer.h): MO_GATE is inserted into CLONE_UNIT_CTOR before the mount-loop test 0x51C22E (`test ecx,ecx; jle 0x51C462`).
       __stdcall (unit, ctor argument 1, &entity-serial slot) -> void: runs the one-mount body for the unit's officer when the unit has no mounts and resolved mount references. */
    KNTWR_BIND_MO_GATE,
    /* --army-solver-* cache assignment route (appended): replaces 57AC3B's call of 539C90 in SOLVER_57AC10.
       thiscall ECX = cache, three stack arguments in order (slotvec, flag, outvec), callee ret 0xC.
       The host preserves the cache wrapper and chooses the verified stock 5373F0 or overlay 18F0A00 assignment clone. */
    KNTWR_BIND_SOLVER_CACHE_ASSIGN,
    KNTWR_BIND_AVOID_ALLOC, KNTWR_BIND_AVOID_FREE,
    KNTWR_BIND_QUERY_MANAGER, KNTWR_BIND_QUERY_SEEN,
    KNTWR_BIND_QUERY_CREATION_GUARD, KNTWR_BIND_QUERY_WRITE_GUARD, KNTWR_BIND_QUERY_SCHEMA_GUARD,
    KNTWR_BIND_QUERY_DEPTH,
    /* Native private 593BD0 store adapter: EBP=system, no stack arguments;
       preserves registers, flags and FP; performs [system+0x28200]=0 once. */
    KNTWR_BIND_VIEW_SYSTEM_EMPTY,
    /* Normal thiscall entry after the private root's existing pending-task join.
       ECX=system, no arguments; host retires native views, invokes one private
       body with the original six-byte prologue, and ends that incarnation. */
    KNTWR_BIND_VIEW_SYSTEM_DESTROY,
    /* noreturn void __cdecl failure(uint32_t detail); uint32_t* __cdecl retain(owner, source, op).
       Retained list operations: 0 lookup (non-null, possibly empty), 1 publish, 2 release. */
    KNTWR_BIND_NEIGHBOR_FAILURE, KNTWR_BIND_NEIGHBOR_RETAIN,
    /* AI_CTRL_SCORER nonempty scan: naked RET gates, ECX=C, [EBP+8]=U, [gate ESP+1C]=R, [gate ESP+20]=T.
       PRE 7B146E returns count or -1 in EAX; POST 7B150C observes native EAX. All other state preserved. */
    KNTWR_BIND_AI_CTRL_RANK_PRE, KNTWR_BIND_AI_CTRL_RANK_POST,
    KNTWR_BIND_ARMY_BOUNDS, /* 57F081 -> 5857A0: ECX = unit, no stack arguments, plain return */
    KNTWR_BIND_ARMY_REGROUP, /* 56CC24 -> 57B0E0: ECX = unit, no stack arguments, plain return */
    KNTWR_BIND_ARMY_REGROUP_DISCOVERY, /* 57B4BB gate: return to cloned 57B4C0 or advance to cloned 57B75B */
    KNTWR_BIND_AVOID_MODEL_ALLOC, /* 50748A: ESI = model, [ESP+4] = byte count, EAX = storage, caller cleanup */
    KNTWR_BIND_COUNT
};
enum kntwr_clone_id {
    KNTWR_CLONE_TICK, KNTWR_CLONE_TASK,
    KNTWR_CLONE_FORM_COMMAND, KNTWR_CLONE_FORM_HELPER, KNTWR_CLONE_FORM_ASSIGN,
    KNTWR_CLONE_BAL_PREFIX, KNTWR_CLONE_BAL_MANAGER, KNTWR_CLONE_BAL_STEP,
    KNTWR_CLONE_BAL_ITEM, KNTWR_CLONE_QUERY, KNTWR_CLONE_QUERY_TABLE, KNTWR_CLONE_QUERY_WRAPPER,
    KNTWR_CLONE_BATCH_CALLEE, KNTWR_CLONE_BATCH_WORKER,
    KNTWR_CLONE_PATH_SCHEDULER, /* 0x81A2C0 body; its call at 0x81A361 reaches CLONE_PATH_STEPPER */
    KNTWR_CLONE_PATH_STEPPER,   /* 0x80F5E0 body; its call at 0x8101F5 reaches BIND_PATH_SOLVE */
    KNTWR_CLONE_UNIT_HIT,       /* 0x809620 private-unit worker: the two virtual getters read the private unit snapshot */
    KNTWR_CLONE_MANAGER,       /* 0x580640..0x58094C and embedded rebased eight-entry switch table */
    KNTWR_CLONE_ACTIVE,        /* 0x583480..0x583566; sixteen call sites route through host timing thunks */
    KNTWR_CLONE_ARMIES,        /* 0x582FB0..0x5830FB; army loop calls CLONE_ARMY, CLONE_AIPASS (x2) and timed 0x550240 */
    KNTWR_CLONE_AIPASS,        /* 0x5832C0..0x583371; four calls (0x55AD60 x2, per-army 0x539E80 and 0x583380) are timed */
    KNTWR_CLONE_ARMY,          /* 0x580320..0x580387; four calls and the army AI tail are timed */
    KNTWR_CLONE_ARMY_UPDATE,   /* 0x580390..0x5805D5; site 18's body, eleven timed direct calls */
    KNTWR_CLONE_AIWRAP,        /* 0x583380..0x58338C; non-null controller conditionally tail-jumps to CLONE_AICTRL */
    KNTWR_CLONE_AICTRL,        /* 0x7B25A0..0x7B274E; fourteen direct calls are timed as sites 26..39 */
    KNTWR_CLONE_AI_STATE_UPDATE,    /* 0x702BB0: vtable 0x133E2D4 slot +8 */
    KNTWR_CLONE_AI_POSITION_UPDATE, /* 0x7A6960: calls AI_SHAPE_SEARCH */
    KNTWR_CLONE_AI_SHAPE_SEARCH,    /* 0x7C7DC0: walk sites 0x7C7FD3 and 0x7C8113 */
    KNTWR_CLONE_AI_WALK,       /* 0x7F1D40: gather and polygon predicate seams */
    KNTWR_CLONE_AI_GATHER,     /* 0x804DD0: spatial candidate traversal and active-interest filter */
    KNTWR_CLONE_PLANNER,       /* 0x7D99F0..0x7D9B13: PROFILE-only attribution; all original virtual calls intact */
    KNTWR_CLONE_BRAIN,         /* 0x66CE00..0x66D6BC: agent brain step (slot +0x0C); every direct callee and two virtual calls are timed sites, rebased two-entry switch table at 0x8BC */
    KNTWR_CLONE_WRAP_6F4660,   /* 0x6F4660..0x6F4697: class wrapper (LOS/registration pre-steps); callees and the brain call are timed sites */
    KNTWR_CLONE_WRAP_602EB0,   /* 0x602EB0..0x602F49: class wrapper (brain, then two post steps); all calls are timed sites */
    KNTWR_CLONE_WRAP_5FCEB0,   /* 0x5FCEB0..0x5FCFAB: class wrapper (brain, four post steps, timed 0x5B9720 tail) */
    KNTWR_CLONE_VISUAL_ENTRY, /* 0x779E60..0x77A162: ECX=this, one unused stack argument, ret 4, void;
                              original one-shot/prelude and entire serial tail, first loop replaced by VISUAL_LOOP */
    KNTWR_CLONE_VISUAL_ITEM,  /* 0x779EA4..0x77A025: unsigned __fastcall(void *self, uint32_t index), plain ret;
                              original body with stack locals/nonvolatiles, returns original [esp+13] status byte */
    KNTWR_CLONE_LOCO_WRAP,       /* 7F0260..7F05F0: ECX=agent, RET; integrates once through LOCO_MOVE */
    KNTWR_CLONE_LOCO_MOVE,       /* 7F08F0..7F14BE: private scratch, explicit host construction, owner services */
    KNTWR_CLONE_LOCO_SELECT,     /* 62A290..62A34D: exact latches/branch; host-timed original staging and 7F7140 reset */
    KNTWR_CLONE_LOCO_CLASS_WRAP, /* 5B2CA0..5B2E48: 132BA04:+10, full wrapper calling LOCO_SELECT */
    KNTWR_CLONE_AI_CONTROLLER,   /* 7C8BD0..7C8C8C + 9-entry switch table: both 7492F0 calls enter AI_CTRL_REBUILD */
    KNTWR_CLONE_ARMY_UNIT,       /* 581F30..5821A7: 581FFB enters ARMY_PREP for the bounds route */
    /* Rebuild 7492F0 (four 749090 calls -> ASSIGN), assignment loop 749090 (batch hooks, scorer gate)
       and node scorer 7B1270 (histogram/identity/distance gates). */
    KNTWR_CLONE_AI_CTRL_REBUILD, KNTWR_CLONE_AI_CTRL_ASSIGN, KNTWR_CLONE_AI_CTRL_SCORER,
    /* Observer LOS route on original scratch: slot 0x13376FC+0x40 -> PS_6A95A0 -> {PS_6C71D0 | PS_7FCA40}
       ... -> PS_808040 -> PS_WALK, the 7F1D40 copy whose 80DCF0 call enters PS_POLY. */
    KNTWR_CLONE_PS_6A95A0, KNTWR_CLONE_PS_6C71D0, KNTWR_CLONE_PS_6CC730, KNTWR_CLONE_PS_808550, KNTWR_CLONE_PS_7FCA40,
    KNTWR_CLONE_PS_7FCA90, KNTWR_CLONE_PS_808040, KNTWR_CLONE_PS_WALK,
    /* --ai-record-test* (appended): the ALTERNATE placement delegate 0x13376AC, slot 16 (0x13376EC) = 0x6A99E0 -> 0x6A94B0 (per-record ladder loop)
       -> PS_6C71D0 / PS_7FCA40; same pure-retarget contract as the PS_* observer chain above. */
    KNTWR_CLONE_PS_6A99E0, KNTWR_CLONE_PS_6A94B0,
    /* --army-solver-memo / --army-solver-shadow (appended; generator solver_configs): dedicated copy of the flag=1 route. R1 slot 0x1331E74:
       617510 -> 65D740 -> 51A530 -> 576B30; second R1 slot 0x1332110 (host gate performs 611CF0's arithmetic): 65D7D0 -> 51A9A0 -> 57AFC0; R2 slot
       0x1325474: 581AE0 -> 576B30; common tail 576B30 -> 57AFC0 -> 555CA0 -> (SOLVER_ASSIGN gate) 18F0A00 -> {5373F0 -> (SOLVER_SHIM), 18F1200 ->
       (SOLVER_SOLVE)}. SOLVER_57AFC0 / SOLVER_555CA0 share the FORM_HELPER / FORM_ASSIGN source spans. */
    KNTWR_CLONE_SOLVER_617510, KNTWR_CLONE_SOLVER_65D740, KNTWR_CLONE_SOLVER_51A530, KNTWR_CLONE_SOLVER_581AE0, KNTWR_CLONE_SOLVER_576B30,
    KNTWR_CLONE_SOLVER_57AFC0, KNTWR_CLONE_SOLVER_555CA0, KNTWR_CLONE_SOLVER_18F0A00, KNTWR_CLONE_SOLVER_5373F0, KNTWR_CLONE_SOLVER_18F1200,
    KNTWR_CLONE_SOLVER_65D7D0, KNTWR_CLONE_SOLVER_51A9A0,
    /* --brain-retarget-jitter / --brain-target-cull (appended): pure-retarget copy of the combat node step 0x676FD0 (node vtable 0x1333E3C slot +8 -> thunk
       0x66D750); its only change is the tracker tick call 0x6775C4 -> KNTWR_BIND_RJ_TRACKER_TICK. */
    KNTWR_CLONE_STEP_676FD0,
    /* --mounted-officer (appended): the unit constructor 0x51B7D0..0x51CA1C with the mount gate inserted before its mount-loop test 0x51C22E (KNTWR_BIND_MO_GATE) and its
       six-entry equipment-kind switch table rebased behind the body. Entered only through the redirected call 0x531340 while --mounted-officer is installed. */
    KNTWR_CLONE_UNIT_CTOR,
    /* --army-solver-* alternate R1/R2 route (appended): 51A530@51A8FD / 581AE0@581B81 -> 584E10@585269 ->
       57AC10@57AC3B -> SOLVER_CACHE_ASSIGN. All other calls and cache/vector lifetime operations remain original. */
    KNTWR_CLONE_SOLVER_584E10, KNTWR_CLONE_SOLVER_57AC10,
    KNTWR_CLONE_AVOID_506C00, KNTWR_CLONE_AVOID_51F150, KNTWR_CLONE_AVOID_593BD0,
    KNTWR_CLONE_AVOID_5472C0, KNTWR_CLONE_AVOID_5B9140, KNTWR_CLONE_AVOID_5B9200,
    KNTWR_CLONE_AVOID_5A8A60, KNTWR_CLONE_AVOID_5A8E60, KNTWR_CLONE_AVOID_5ACE90,
    KNTWR_CLONE_AVOID_5BD6E0, KNTWR_CLONE_AVOID_5ACEC0,
    KNTWR_CLONE_QUERY_ID, KNTWR_CLONE_QUERY_ID_TABLE,
    KNTWR_CLONE_QUERY_649560, KNTWR_CLONE_QUERY_6F6620, KNTWR_CLONE_QUERY_7F1ED0,
    KNTWR_CLONE_QUERY_801140, KNTWR_CLONE_QUERY_804690, KNTWR_CLONE_QUERY_81AE40, KNTWR_CLONE_QUERY_52EDB0,
    KNTWR_CLONE_QUERY_CREATE_7EB610, KNTWR_CLONE_QUERY_WRITE_629180, KNTWR_CLONE_QUERY_WRITE_65FF20,
    /* AVOID_5A8A60 joins the native pending task before entering this prologue-free body. */
    KNTWR_CLONE_AVOID_5A8A60_BODY,
    KNTWR_CLONE_NEIGHBOR_513760, KNTWR_CLONE_NEIGHBOR_51DDB0, KNTWR_CLONE_NEIGHBOR_51FC30,
    KNTWR_CLONE_NEIGHBOR_53B970, KNTWR_CLONE_NEIGHBOR_53CBD0, KNTWR_CLONE_NEIGHBOR_5428A0,
    KNTWR_CLONE_NEIGHBOR_54C2B0, KNTWR_CLONE_NEIGHBOR_54C9D0, KNTWR_CLONE_NEIGHBOR_554600,
    KNTWR_CLONE_NEIGHBOR_554E40, KNTWR_CLONE_NEIGHBOR_55C500, KNTWR_CLONE_NEIGHBOR_5622E0,
    KNTWR_CLONE_NEIGHBOR_563AB0, KNTWR_CLONE_NEIGHBOR_5819D0, KNTWR_CLONE_NEIGHBOR_585EC0,
    KNTWR_CLONE_NEIGHBOR_601500, KNTWR_CLONE_NEIGHBOR_643270, KNTWR_CLONE_NEIGHBOR_6562E0,
    KNTWR_CLONE_NEIGHBOR_65B230, KNTWR_CLONE_NEIGHBOR_790C70, KNTWR_CLONE_NEIGHBOR_799B90,
    KNTWR_CLONE_NEIGHBOR_7CFA50, KNTWR_CLONE_NEIGHBOR_7D23E0, KNTWR_CLONE_NEIGHBOR_7D2CF0,
    KNTWR_CLONE_NEIGHBOR_835870, KNTWR_CLONE_NEIGHBOR_837900, KNTWR_CLONE_NEIGHBOR_839B90,
    KNTWR_CLONE_NEIGHBOR_83D060, KNTWR_CLONE_NEIGHBOR_83D9F0, KNTWR_CLONE_NEIGHBOR_83E660,
    KNTWR_CLONE_NEIGHBOR_83F060, KNTWR_CLONE_NEIGHBOR_841FB0, KNTWR_CLONE_NEIGHBOR_842990,
    KNTWR_CLONE_NEIGHBOR_843AD0, KNTWR_CLONE_NEIGHBOR_844B20, KNTWR_CLONE_NEIGHBOR_84B400,
    KNTWR_CLONE_NEIGHBOR_84BE30, KNTWR_CLONE_NEIGHBOR_84EC60,
    KNTWR_CLONE_NEIGHBOR_552620, KNTWR_CLONE_NEIGHBOR_6C9C60, KNTWR_CLONE_NEIGHBOR_6C9D50,
    KNTWR_CLONE_NEIGHBOR_6C9E40, KNTWR_CLONE_NEIGHBOR_701140, KNTWR_CLONE_NEIGHBOR_7011B0,
    KNTWR_CLONE_NEIGHBOR_7011E0, KNTWR_CLONE_NEIGHBOR_701260, KNTWR_CLONE_NEIGHBOR_701310,
    KNTWR_CLONE_NEIGHBOR_701430, KNTWR_CLONE_NEIGHBOR_7015C0,
    KNTWR_CLONE_NEIGHBOR_18EFA00, /* approved image's 83F060 entry trampoline */
    KNTWR_CLONE_ARMY_PREP_BOUNDS, /* 57F070 prefix calls private prelude then bounds; resumes native 57F086 */
    KNTWR_CLONE_ARMY_PREP_REGROUP, /* 56CBF0, RET 4 */
    KNTWR_CLONE_ARMY_REGROUP, /* 57B0E0 including native discovery fallback and cleanup */
    KNTWR_CLONE_COUNT
};
/* Private uint32_t lists have this many unit pointers followed by one count.
   Only the roots are entry hooks. Span covers the instructions touched by CAS8. */
#define KNTWR_NEIGHBOR_CAPACITY 2048u
#define KNTWR_NEIGHBOR_ROOTS(X) \
    X(0x513760u, KNTWR_CLONE_NEIGHBOR_513760, 8u) \
    X(0x51DDB0u, KNTWR_CLONE_NEIGHBOR_51DDB0, 8u) \
    X(0x51FC30u, KNTWR_CLONE_NEIGHBOR_51FC30, 8u) \
    X(0x53B970u, KNTWR_CLONE_NEIGHBOR_53B970, 8u) \
    X(0x53CBD0u, KNTWR_CLONE_NEIGHBOR_53CBD0, 9u) \
    X(0x5428A0u, KNTWR_CLONE_NEIGHBOR_5428A0, 14u) \
    X(0x54C2B0u, KNTWR_CLONE_NEIGHBOR_54C2B0, 8u) \
    X(0x54C9D0u, KNTWR_CLONE_NEIGHBOR_54C9D0, 9u) \
    X(0x554600u, KNTWR_CLONE_NEIGHBOR_554600, 8u) \
    X(0x554E40u, KNTWR_CLONE_NEIGHBOR_554E40, 8u) \
    X(0x55C500u, KNTWR_CLONE_NEIGHBOR_55C500, 8u) \
    X(0x5622E0u, KNTWR_CLONE_NEIGHBOR_5622E0, 12u) \
    X(0x563AB0u, KNTWR_CLONE_NEIGHBOR_563AB0, 9u) \
    X(0x5819D0u, KNTWR_CLONE_NEIGHBOR_5819D0, 9u) \
    X(0x585EC0u, KNTWR_CLONE_NEIGHBOR_585EC0, 8u) \
    X(0x601500u, KNTWR_CLONE_NEIGHBOR_601500, 8u) \
    X(0x643270u, KNTWR_CLONE_NEIGHBOR_643270, 9u) \
    X(0x6562E0u, KNTWR_CLONE_NEIGHBOR_6562E0, 13u) \
    X(0x65B230u, KNTWR_CLONE_NEIGHBOR_65B230, 9u) \
    X(0x790C70u, KNTWR_CLONE_NEIGHBOR_790C70, 8u) \
    X(0x799B90u, KNTWR_CLONE_NEIGHBOR_799B90, 14u) \
    X(0x7CFA50u, KNTWR_CLONE_NEIGHBOR_7CFA50, 14u) \
    X(0x7D23E0u, KNTWR_CLONE_NEIGHBOR_7D23E0, 14u) \
    X(0x7D2CF0u, KNTWR_CLONE_NEIGHBOR_7D2CF0, 14u) \
    X(0x835870u, KNTWR_CLONE_NEIGHBOR_835870, 8u) \
    X(0x837900u, KNTWR_CLONE_NEIGHBOR_837900, 9u) \
    X(0x839B90u, KNTWR_CLONE_NEIGHBOR_839B90, 8u) \
    X(0x83D060u, KNTWR_CLONE_NEIGHBOR_83D060, 8u) \
    X(0x83D9F0u, KNTWR_CLONE_NEIGHBOR_83D9F0, 8u) \
    X(0x83E660u, KNTWR_CLONE_NEIGHBOR_83E660, 8u) \
    X(0x83F060u, KNTWR_CLONE_NEIGHBOR_83F060, 14u) \
    X(0x841FB0u, KNTWR_CLONE_NEIGHBOR_841FB0, 8u) \
    X(0x842990u, KNTWR_CLONE_NEIGHBOR_842990, 9u) \
    X(0x843AD0u, KNTWR_CLONE_NEIGHBOR_843AD0, 8u) \
    X(0x844B20u, KNTWR_CLONE_NEIGHBOR_844B20, 9u) \
    X(0x84B400u, KNTWR_CLONE_NEIGHBOR_84B400, 14u) \
    X(0x84BE30u, KNTWR_CLONE_NEIGHBOR_84BE30, 9u) \
    X(0x84EC60u, KNTWR_CLONE_NEIGHBOR_84EC60, 9u)
/* Offset inside CLONE_BAL_ITEM of original 0x6F5936 (the BAL_PREFIX tail entry; BAL_ITEM spans 0x6F54E0..0x6F6617 and
   has no insertions before it). The generator asserts this value against the planned layout. */
#define KNTWR_BAL_ITEM_TAIL_OFFSET 0x456u
/* Sum of the four one-owner LOCO emitted body sizes, excluding arena alignment; generator asserted. */
#define KNTWR_LOCO_CLONE_BYTES 0x1109u
/* --army-solver-*: offset inside CLONE_SOLVER_18F0A00 of the return address of its 5373F0 call (original 0x18F0A96); the clone has no
   insertions, so it is the source offset. KNTWR_BIND_SOLVER_SHIM compares the SOLVER_5373F0 clone's frame with clone base + this. The
   generator asserts the value against the planned layout and the trampoline constant. */
#define KNTWR_SOLVER_ASSIGN_RET_OFFSET 0x96u
/* Discovery success returns to 57B75B inside CLONE_ARMY_REGROUP; generator checks the emitted layout. */
#define KNTWR_ARMY_REGROUP_SUCCESS_OFFSET 0x67Bu
/* A source span hash is FNV-1a64 over bytes with HIGHLOW relocations normalized
   back to preferred image base 0x400000. Relocation offsets are sorted. */
typedef struct kntwr_source_spec {
    uint32_t va, size;
    uint64_t hash;
    const uint32_t *relocations;
    uint32_t relocation_count;
} kntwr_source_spec;

/* Copy and literal operations are applied first. Fixups then address live game
   image (IMAGE), another emitted clone (CLONE), or a supplied binding (BINDING).
   Relative fixup base is destination field end, not instruction start. */
enum kntwr_target_kind { KNTWR_TARGET_IMAGE, KNTWR_TARGET_CLONE, KNTWR_TARGET_BINDING };
enum kntwr_op_kind { KNTWR_COPY, KNTWR_LITERAL, KNTWR_ABSOLUTE, KNTWR_RELATIVE };
typedef struct kntwr_clone_op {
    uint32_t kind, destination, size;
    uint32_t source; /* source-spec index for COPY; target kind for fixups */
    uint32_t offset; /* source offset for COPY; target identifier for fixups */
    int32_t addend;
    const uint8_t *literal;
} kntwr_clone_op;
typedef struct kntwr_clone_spec {
    uint32_t size;
    const kntwr_clone_op *operations;
    uint32_t operation_count;
} kntwr_clone_spec;
typedef struct kntwr_clone_set {
    void *allocation;
    uint32_t allocation_bytes;
    uint32_t entries[KNTWR_CLONE_COUNT];
} kntwr_clone_set;

/* Census metadata is generated from analysis/native-grid-reader-census.json.
   Fields name original callsites and emitted fields; targets remain ordinary
   clone fixups, so instrumentation wraps rather than replaces their semantics. */
typedef struct kntwr_grid_reader_spec { uint32_t va, end; } kntwr_grid_reader_spec;
typedef struct kntwr_grid_edge_spec { uint32_t reader, site, clone, field; } kntwr_grid_edge_spec;
typedef struct kntwr_grid_range_spec { uint32_t reader, clone, begin, end; } kntwr_grid_range_spec;
typedef struct kntwr_exclusion_clone_site { uint32_t clone, offset, source_va; } kntwr_exclusion_clone_site;
const kntwr_exclusion_clone_site* kntwr_exclusion_clone_sites(uint32_t* count);
const kntwr_grid_reader_spec* kntwr_grid_reader_specs(uint32_t* count);
const kntwr_grid_edge_spec* kntwr_grid_edge_specs(uint32_t* count);
/* Monitor-only, before building unpublished clones. Zero keeps the old layout
   and call destinations exactly unchanged. Callback is cdecl void(edge_index). */
void kntwr_clones_grid_callback(uint32_t callback);
/* Monitor-only: finish the relocated private TICK before sealing the arena.
   A rejected call pin discards the entire unpublished allocation. */
typedef int (*kntwr_tick_instrument_fn)(uint8_t* tick, uint32_t bytes);
void kntwr_clones_tick_callback(kntwr_tick_instrument_fn instrument);
/* Sampler-only: maps an EIP in a census-built private arena (primary or participant) to a reader index, or
   UINT32_MAX. Arena headers carry the clone entries, so no global allocation registry can dangle. Never
   treats gate time as reader time. Call only after the sampled thread has been resumed. */
uint32_t kntwr_clones_grid_reader(uint32_t eip);
/* Static route class (KNTWR_GRID_ROUTE_*) of an edge's resolved destination, from its relative fixup.
   Generator-reported unresolved references (internal calls/direct jumps it cannot gate) are counted here. */
uint32_t kntwr_grid_edge_route(uint32_t edge);
uint32_t kntwr_grid_unresolved_edges(void);
/* Maps an address inside the primary arena `set` to its clone id (*clone, UINT32_MAX when none) and the
   preferred-base original VA of the copied source byte, or 0 for emitted literal bytes / foreign addresses.
   Pure metadata lookup: reads no clone bytes. */
uint32_t kntwr_clone_origin(const kntwr_clone_set* set, uint32_t address, uint32_t* clone);

/* Returns zero on success. Error detail identifies the source or clone index.
   On failure only unpublished storage is released. After publication callers
   must retain allocation until process exit, even after restoring all slots. */
uint32_t kntwr_build_clones(uint32_t image_base, const uint32_t bindings[KNTWR_BIND_COUNT],
                          kntwr_clone_set *out, uint32_t *detail);
/* Duplicate the already validated private MOVE/WRAP pair for one pool participant, plus (class_wrap != 0) the validated
   LOCO_CLASS_WRAP clone whose LOCO_SELECT call is retargeted to the host `select` (thiscall, receiver only).
   Rewrites metadata-described fixups only, including private scratch bindings;
   never reads or modifies executable image text. The unpublished set may be
   released once dispatch has joined (no external code pointer is published). */
uint32_t kntwr_build_loco_participant(uint32_t wrap, uint32_t move, uint32_t class_wrap, uint32_t select,
    const uint32_t bindings[KNTWR_BIND_COUNT], kntwr_clone_set* out);
/* Owner-only widened neighborhood bodies. The four list writers replace
   6C9D50, 701260, 6C9E40 and 701310. Optional planner gates wrap the
   widened collectors (including their failure paths) and map queries. */
typedef struct kntwr_army_projection_routes {
    uint32_t flank_allies, flank_enemies, controller_allies, controller_enemies, intersects;
    uint32_t corridor_enemies, corridor_allies, endpoint, reachable;
} kntwr_army_projection_routes;
uint32_t kntwr_build_army_projection(const kntwr_clone_set* primary, uint32_t image_base,
    const uint32_t bindings[KNTWR_BIND_COUNT], const kntwr_army_projection_routes* routes, kntwr_clone_set* out);
/* W9 worker instruction graph. Source bytes are copied only after normalized
   hash validation. Registers use x86 encoding (EAX=0..EDI=7; 8 means absent).
   Memory operands retain native pointer identity; the private engine translates
   each effective address before the original arithmetic instruction executes. */
enum kntwr_army_instruction_kind {
    KNTWR_ARMY_PLAIN, KNTWR_ARMY_MEMORY, KNTWR_ARMY_CALL,
    KNTWR_ARMY_JUMP, KNTWR_ARMY_CONDITIONAL, KNTWR_ARMY_RETURN,
    KNTWR_ARMY_WARM, KNTWR_ARMY_REFUSE, KNTWR_ARMY_STRING
};
typedef struct kntwr_army_instruction {
    uint32_t va, size;
    uint64_t hash;
    uint32_t relocations, kind, target, fallthrough;
    uint32_t base, index, scale, displacement, memory_bytes, write;
    uint32_t temporary, modrm, address_end, condition, reason;
} kntwr_army_instruction;
typedef struct kntwr_army_table_word { uint32_t address, value; } kntwr_army_table_word;
const kntwr_army_instruction* kntwr_army_private_specs(uint32_t* count);
const kntwr_army_table_word* kntwr_army_private_tables(uint32_t* count);
#ifdef __cplusplus
}
#endif
#endif
