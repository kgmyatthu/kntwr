# KNTWR

KNTWR (Kaung's Napoleon Total War Runtime) is a native multithreading launcher and runtime for **Napoleon: Total War**.
`KNTWR.exe` starts the game suspended, applies an in-memory gameplay patch, injects `kntwr_runtime.dll`, and lets the
runtime run selected parts of the battle simulation (pathing, movement, collision, AI planning, rendering preparation) on
worker threads. Nothing on disk is modified: your game files stay stock.

## Requirements

- Windows, x86 or x64 (the launcher and runtime are 32-bit, like the game).
- The **stock Steam** `Napoleon.exe` (SHA-256 `44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054`).
  Modified, cracked, or pre-patched executables are rejected. If in doubt, use Steam > Properties > Installed Files >
  Verify integrity of game files.
- No game files are shipped here.

## Quick start

1. Download `KNTWR-X.Y.Z-windows-x86.zip` from [Releases](../../releases) and verify it (below).
2. Extract `KNTWR.exe` and `kntwr_runtime.dll` into the **same** folder (any folder; they do not go into the game folder).
3. Run `KNTWR.exe`. It finds the game through the saved configuration, then your Steam libraries; if nothing is found it
   opens a folder picker and remembers the choice in `config.json` next to `KNTWR.exe`.
4. The default is the shipping feature set (`--features all,cavalry_orbit`). `KNTWR.exe --help` lists every option;
   `KNTWR.exe --version` prints the version; `KNTWR.exe --check` is a read-only environment check.

Run `KNTWR.exe --console` to see launcher output in a console window.

## Large battles (experimental)

Large-battle capacity is a separate opt-in; it is not implied by `--features all`, and the default feature set is unchanged.
The observed checkpoint used this feature configuration:

```powershell
KNTWR.exe --large-battle --features all --workers 8 --no-focus --va-watch
```

The stock executable requirement and SHA-256 launch check above still apply. The large-battle gameplay overlay and runtime
hooks are applied **in memory only**; `Napoleon.exe` and the other game files on disk remain stock. `--large-battle`
rejects combinations with the unsupported experimental FORMATION and BALLISTICS features. Collision remains enabled and
the battle workload is not reduced.

### Observed 120,000-man checkpoint

On 2026-11-06, candidate 11 launched the stock Steam game and ran a 120-unit fixture containing 120,000 serialized men
for 60.204996 seconds. Simulation ticks advanced from 12 to 374 (362 ticks). The census recorded 129,682 distinct valid
primary registry records and 129,682 distinct valid work registry records, with no invalid records or duplicates; it
excluded 16,528 secondary records. These registry-record counts are not a gameplay-entity headcount. An owned, normal
`WM_CLOSE` exited both the game (PID 41404) and launcher (PID 24192) with code 0. Final-frame inspection showed formed
units, cavalry, firing, and both sides on the minimap.

This is one checkpoint, not certification: the final image does not establish continuous visual correctness, and tick
advancement does not establish long-duration stability, multiplayer/determinism safety, or performance. This is not a
release-distribution update. The final local native regression gate passed all 70 tests. Capacity remains bounded: merged-ID storage has 262,144 slots
(131,072 primary), and the known serial-allocation ceiling is 262,176, with 262,175 the last valid serial; secondary and
lifetime-created IDs count toward that ceiling. This is not an unlimited-army claim.

## Verify a download

Each release contains `KNTWR-X.Y.Z-windows-x86.zip` and `SHA256SUMS.txt` (lowercase hex, two spaces, filename).

```powershell
(Get-FileHash .\KNTWR-1.0.0-windows-x86.zip -Algorithm SHA256).Hash.ToLowerInvariant()
Get-Content .\SHA256SUMS.txt
```

The two hashes must match. Release archives also carry a GitHub build-provenance attestation, which ties the file to the
workflow run that built it:

```powershell
gh attestation verify .\KNTWR-1.0.0-windows-x86.zip --repo kgmyatthu/kntwr
```

## Build

Requires Visual Studio with the MSVC x86 toolset and CMake 3.21 or newer. Only MSVC / Win32 / Release is supported.

```powershell
cmake -S . -B build -A Win32 -DKNTWR_BUILD_TESTS=ON
cmake --build build --config Release --parallel
```

Outputs: `build/bin/Release/KNTWR.exe` and `build/bin/Release/kntwr_runtime.dll`. Presets for Ninja
(run from an x86 developer shell) and Visual Studio 2026 are in `CMakePresets.json`.

## Tests

```powershell
ctest --test-dir build -C Release --output-on-failure -LE "image|assets"
```

That is exactly what GitHub Actions runs: the self-contained native, synthetic, and audit tests. It needs no game data.

The other tests (labels `image` and `assets`) compare the port against the original game machine code and pinned
captures, so they need the private inputs that cannot be hosted here:

```powershell
cmake -S . -B build -A Win32 -DKNTWR_BUILD_TESTS=ON `
  -DKNTWR_TEST_IMAGE=<patched pinned image> -DKNTWR_STOCK_IMAGE=<stock Napoleon.exe> -DKNTWR_TEST_ASSETS=<captures dir>
ctest --test-dir build -C Release --output-on-failure
```

Tests whose input is missing are not registered, never registered as passing. CI is therefore a build-and-self-test gate;
the full image suite is a manual release prerequisite (see [docs/RELEASING.md](docs/RELEASING.md)).

## Safety and antivirus

KNTWR creates the game process suspended, patches it in memory, and loads a DLL into it. Tools that do this resemble what
some antivirus products flag, and the binaries are **not code signed**. Verify the hash and attestation, build from source
if you prefer, and add an exclusion only for the folder you trust. It does not touch your game files, but use it at your
own risk.

## Changes and releases

See [CHANGELOG.md](CHANGELOG.md). Release procedure: [docs/RELEASING.md](docs/RELEASING.md).
