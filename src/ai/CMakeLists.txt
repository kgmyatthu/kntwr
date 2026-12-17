# AI planner levers on the original native code (async think, census, controller batch/geometry, planner prepass/search, ...).
kntwr_runtime_sources(
  kntwr_ai_async2.cpp
  kntwr_ai_census.cpp
  kntwr_ai_ctrl_batch.cpp
  kntwr_ai_ctrl_geometry.cpp
  kntwr_ai_ctrl_phases.cpp
  kntwr_ai_deferred.cpp
  kntwr_claim_once.cpp
  kntwr_engage_census.cpp
  kntwr_planner_prepass.cpp
  kntwr_planner_search.cpp
  kntwr_record_test.cpp
  kntwr_spiral.cpp
  kntwr_terrain_merge_guard.cpp
  kntwr_walk_memo.cpp
)
