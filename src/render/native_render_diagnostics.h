#ifndef KNTWR_NATIVE_RENDER_DIAGNOSTICS_H
#define KNTWR_NATIVE_RENDER_DIAGNOSTICS_H
#include <stdint.h>

/* Instances count queue entries, not soldiers. The single executor visits one
   entry per iteration. Multipass draws can repeat geometry; submissions cover
   only 12519D0 and must not be subtracted from consumption to infer loss. */
#define KNTWR_RENDER_CLASSES "weighted", "rigid", "unknown"
#define KNTWR_RENDER_MODES "stream", "replicated", "other", "single"
#define KNTWR_RENDER_FIELDS(X) \
    X(version) X(installed) X(refused_va) \
    X(weighted_submitted_at_12519d0) X(rigid_submitted_at_12519d0) X(unknown_submitted_at_12519d0) \
    X(weighted_tagged_at_12519d0) X(rigid_tagged_at_12519d0) X(unknown_tagged_at_12519d0) \
    X(weighted_upload_sequence) X(weighted_upload_source) X(weighted_upload_hresult) \
    X(weighted_success_sequence) X(weighted_success_source) X(weighted_upload_failures) \
    X(weighted_failure_sequence) X(weighted_failure_source) X(weighted_failure_hresult) \
    X(other_effect_calls) X(other_effect_failures) X(other_effect_last_failure_hresult)
#define KNTWR_RENDER_ROW_FIELDS(X) \
    X(consumed_groups) X(consumed_instances) X(max_group) \
    X(buffer_calls) X(buffer_failures) X(buffer_last_failed_instances) \
    X(bind_calls) X(bind_failures) X(bind_last_failed_instances) \
    X(draw_calls) X(draw_instances) X(draw_failures) X(draw_last_failure_hresult) \
    X(draw_last_failed_instances) X(draw_last_failed_vertices) X(draw_last_failed_primitives)

#ifdef __cplusplus
namespace kntwr_render_diagnostics {
using U = uint32_t;
#define KNTWR_RENDER_INDEX(name) name,
enum Field : U { KNTWR_RENDER_FIELDS(KNTWR_RENDER_INDEX) HeaderWords };
enum RowField : U { KNTWR_RENDER_ROW_FIELDS(KNTWR_RENDER_INDEX) RowWords };
#undef KNTWR_RENDER_INDEX
enum Renderer : U { Weighted, Rigid, Unknown, RendererCount };
enum Mode : U { Stream, Replicated, Other, Single, ModeCount };
constexpr U Row(Renderer renderer, Mode mode) { return HeaderWords + (U(renderer) * ModeCount + mode) * RowWords; }
constexpr U Words = HeaderWords + U(RendererCount) * ModeCount * RowWords;

// Returns zero or the first refused preferred VA. The host pins the DLL before install.
// A refused draw prerequisite starts a fresh refused generation without patching sites.
U Install(U imageBase, U imageSize, U drawRefusal = 0);
U Remove();
void Snapshot(volatile U* destination);
}
#endif
#endif
