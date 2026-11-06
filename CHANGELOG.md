# Changelog

All notable changes are recorded here. Versions follow `X.Y.Z`; the single source of truth is
`project(kntwr VERSION X.Y.Z)` in `CMakeLists.txt`.

## [Unreleased]

### Added

- `--large-battle` (explicit opt-in, not implied by `--features all`; the default feature set is unchanged): expands
  large-army handling while preserving the stock SHA-256 launch gate. The gameplay overlay and runtime hooks change the
  live process only, never the stock executable or other game files on disk. Unsupported experimental FORMATION and
  BALLISTICS combinations are rejected; collision remains enabled and the battle workload is not reduced.
- Large-battle runtime capacity: collision IDs remain 32-bit, with repaired bitmap, 16-bit query, and exclusion handling;
  the 20/12 visual paths have full producer/consumer handling. Merged-ID storage provides 262,144 slots versus 131,072
  primary slots, contact arenas grow within the measured virtual-address budget, and streamed candidate counts use the
  derived candidate-count domain rather than an arbitrary four-million cap; no candidate array is allocated. Native TBB joining and true outer-destructor
  completion are preserved for normal exit. The large visual schema and DLL remain pinned for the process lifetime;
  stopping monitoring is not a full visual detach.
- `--wounded[=PCT]` (implied by `--features all` at the default 33%; `--no-wounded` opts out): PCT percent
  of shot deaths whose death clip carries a `FACE_DOWN`/`FACE_UP` orientation tag enter the stock
  wounded state (idle/injury/crawl loops) instead of becoming a static corpse. Uses only stock
  clips and the stock wounded state machine; two 8-byte entry detours: the death state commit, and
  the animation-table unique-clip builder, where the render pose-category remap is repaired before
  clip slots are assigned (the stock table maps every `WOUNDED_*`/`FALL_OVER_*` category to "no
  pose", which froze wounded men visually; repairing it after slot assignment instead crashed the
  keyframe sampler with slot -1). Untagged men death clips are FACE-tagged at table build from a generated orientation table (221 clips classified by final-frame forward kinematics; generator tools/gen_wounded_orient.py), raising wounded eligibility from ~2% to ~90% of shot deaths. Gameplay change: every multiplayer peer must run the same setting.
- `--gameplay-only`: replace the default `all,cavalry_orbit` feature set with no optimizations and
  every gameplay feature (cavalry orbit plus the implied `--mounted-officer`, `--drag-ladder`,
  `--wounded` at the default 33%). The `--no-*` opt-outs and an explicit `--wounded=PCT` still
  apply; exclusive with `--features`.

### Fixed

- Live `--receipt` publishing no longer aborts for the rest of the run when a concurrent reader
  (tail/poller) holds the receipt open during the atomic replace; sharing violations are retried
  briefly (up to 500 ms) before failing.

### Changed

- `--drag-ladder` (60-file drag-out frontage ladder) is now implied by `--features all`;
  `--no-drag-ladder` opts out. Gameplay change: every multiplayer peer must run the same setting.
- `--features all` now implies `cavalry_orbit` (already in the default set); `--no-cavalry-orbit`
  opts out, and listing the exclusive `ai_async2`/`brain2` suppresses the implication.
- `--wounded` is now implied by `--features all` at the default 33% (user acceptance after live
  battles); `--no-wounded` opts out, an explicit `--wounded=PCT` keeps its percent. Gameplay
  change: every multiplayer peer must run the same setting.

### Validation

- 2026-11-06 candidate 11 (`F:/NTW2/work/tmp/kntwr-visible-capacity-proof-20261106-candidate-11-normal-exit/`) used
  `--large-battle --features all --workers 8 --no-focus --va-watch` with the 120,000-man replay. The stock Steam game
  completed a 60.204996-second, 120-unit/120,000-serialized-man checkpoint. Ticks advanced from 12 to 374; 129,682
  distinct valid primary registry records and 129,682 distinct valid work registry records had no invalid records or
  duplicates, with 16,528 secondary records excluded. These registry-record counts are not gameplay-entity headcounts.
  Final-frame inspection showed formed units, cavalry, firing, and both sides on the minimap. Owned normal `WM_CLOSE`
  teardown exited game PID 41404 and launcher PID 24192 with code 0. This single checkpoint is not continuous visual
  verification, a long-duration or multiplayer/determinism test, a performance certification, or a distribution update.
  The final local native regression gate passed all 70 tests in 354.82 seconds. The known serial ceiling is 262,176 (last valid 262,175), including secondary and lifetime-created
  IDs; capacity is not unlimited.

## [1.0.0] - 2026-10-28

First tagged release.

### Added
- `KNTWR.exe` launcher: starts stock Steam `Napoleon.exe` suspended, applies the gameplay patch in memory, and installs
  `kntwr_runtime.dll`. Game files on disk are never modified; unsupported executables are rejected by SHA-256.
- Game discovery: saved `config.json`, then every Steam library, then an interactive folder picker. `--game`, `--setup`,
  `--check`/`--validate-only`, `--no-launch`, and `--replay` options.
- Multithreaded runtime (`kntwr_runtime.dll`) with the shipping feature set `all,cavalry_orbit`: batched work dispatch
  (batch64), asynchronous AI planning, visual loop sharding, native locomotion with an owned soldier grid, and the soft
  collision solver with contact workers.
- Default-on helpers in the shipping set: tick P-core pinning on hybrid CPUs, bit-exact army solver memoisation, AI
  claim-once and target-cull, mounted officers, cavalry orbit, and allocator/arena release fixes that lower virtual-address
  pressure in large battles.
- Opt-in diagnostics and profiling (`--profile`, `--va-watch`, censuses) that never change simulation results.
- `--version`: prints `KNTWR 1.0.0` and exits before any game lookup.
- Windows VERSIONINFO (company, product, description, file/product version) on `KNTWR.exe` and `kntwr_runtime.dll`.
- Native test suite registered with CTest (oracles against the original game code, synthetic tests, PE/payload audits,
  `kntwr_launcher_version`).
- GitHub Actions CI (build + image-free tests on every push to `main` and pull request) and tag-driven releases with
  `SHA256SUMS.txt` and a build-provenance attestation. Dependabot keeps the workflow actions current.

### Notes
- Binaries are not code signed.
- CI cannot run the `image`/`assets` tests (they need the proprietary game image and local captures); the full suite is run
  locally before each release.

[Unreleased]: https://github.com/kgmyatthu/kntwr/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/kgmyatthu/kntwr/releases/tag/v1.0.0
