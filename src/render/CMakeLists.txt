# Render-batch helpers (MASM, position independent: ECX/ESP-relative only)
add_library(kntwr_render_batch OBJECT native_render_batch.asm)
# /Cp: ml.exe upper-cases identifiers by default; the exported names (append_vec3, flush_vec3, batch_contract) are lower case.
target_compile_options(kntwr_render_batch PRIVATE /Cp)
kntwr_runtime_sources(
  kntwr_arena_release.cpp
  native_variant_identity.cpp
  native_weighted_render_list.cpp
  native_render_diagnostics.cpp
  native_frame_phases.cpp
  native_memory_trace.cpp
  native_vegetation_trace.cpp
  native_impostor_draw.cpp
  native_cloth_stream.cpp
  native_effect_erase.cpp
  native_actor_frame.cpp
  native_far_cull.cpp
)
