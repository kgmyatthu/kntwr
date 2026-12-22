/*
 * KNTWR.exe - native launcher for KNTWR, Kaung's Napoleon Total War Runtime (x86 multithreading runtime for Napoleon Total War).
 *
 * Flow: locate game directory (--game argument, else the saved configuration, else every Steam library, else -- interactively
 * only -- a folder picker) -> validate Napoleon.exe (PE32/i386 + SHA-256 pin, streamed, no heap
 * copy) -> validate the adjacent runtime DLL (PE32/i386 DLL, start/stop/state/profile/trace/variant_bootstrap exports, file-mapped, no
 * heap copy) -> refuse if any Napoleon.exe is already running -> CreateProcessW the game. Large mode next loads and verifies
 * the runtime through remote ntdll!LdrLoadDll and calls kntwr_variant_bootstrap before the initial thread resumes; other
 * modes wait for loader stability and use remote LoadLibraryW. Both paths verify the remote lifetime (image file identity,
 * main module base), verify the remote module against the local file, then call kntwr_start(config) and monitor kntwr_state
 * until game exit, Ctrl+C or --observe-seconds.  Activation is only reported when the in-process status says ACTIVE with every requested
 * feature bit set. Game files are read-only; outputs are --receipt and its .profile.bin / .ticks.bin companions.
 *
 * Contract with kntwr_runtime.dll (include/kntwr_runtime.h):
 *   kntwr_start  (_kntwr_start@4)  WINAPI thread entry, param = pointer to kntwr_config in the game; returns 0 on success.
 *   kntwr_stop   (_kntwr_stop@4)   WINAPI thread entry; returns 0 on success.
 *   kntwr_variant_bootstrap (_kntwr_variant_bootstrap@4) WINAPI thread entry, param = native image base; returns 0 on success.
 *   kntwr_state  (DATA export)    a kntwr_status object (128 bytes, sequence-locked); read with ReadProcessMemory.
 *   kntwr_trace  (DATA export)    966688-byte ABI 8 tick ring followed by optional soldier work; live snapshots are observational.
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <stdarg.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "loco/native_loco.h" /* C-compatible labels for all append-only LOCO status rows. */
#include "collision/native_contact.h"
#include "render/native_render_diagnostics.h"

#include "kntwr_runtime.h"
#include "profile/kntwr_profile.h"
#include "core/kntwr_gameplay_patch.h"
#include "setup.h"
#include "timer_stream.h"
#include "sample_stream.h"

#if !defined(_M_IX86) && !defined(__i386__)
#error "KNTWR.exe must be built as a 32-bit x86 executable: it resolves 32-bit system exports for the 32-bit game process."
#endif

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

#ifndef KNTWR_RUNTIME_DLL_NAME
#define KNTWR_RUNTIME_DLL_NAME "kntwr_runtime.dll"
#endif
#define KNTWR_WIDEN2(x) L##x
#define KNTWR_WIDEN(x) KNTWR_WIDEN2(x)
#define RUNTIME_DLL_NAME KNTWR_WIDEN(KNTWR_RUNTIME_DLL_NAME)

#define GAME_EXE_NAME L"Napoleon.exe"
#define KNTWR_STEAM_APP_ID L"34030"   /* Total War: NAPOLEON - Definitive Edition (steamapps/appmanifest_34030.acf) */
#define MAXP 4096u
#include "army/unit_order_collector.h"

enum {
    EXIT_OK = 0,
    EXIT_USAGE = 1,
    EXIT_VALIDATE = 2,     /* game or runtime DLL missing / unsupported */
    EXIT_CONFLICT = 3,     /* a Napoleon.exe is already running */
    EXIT_LAUNCH = 4,       /* CreateProcessW failed or the game died before install */
    EXIT_INSTALL = 5,      /* remote load / verification / kntwr_start failed */
    EXIT_RUNTIME_FAILED = 6,   /* runtime reported FAILED (or stopped unexpectedly) */
    EXIT_NOT_ACTIVE = 7,   /* armed, but all requested features never became ACTIVE */
    EXIT_INTERRUPTED = 8,  /* Ctrl+C: runtime stop requested and completed */
    EXIT_STOP_FAILED = 9,  /* Ctrl+C: runtime stop failed or timed out */
    EXIT_RECEIPT = 10,     /* everything else succeeded but the receipt could not be written */
    EXIT_GAME_STOP_FAILED = 11 /* owned game did not exit after the observation bound */
};

/* ------------------------------------------------------------------------------------------------ console output */
static HANDLE g_hout, g_herr;
static BOOL g_out_con, g_err_con;
static wchar_t g_err_text[2048];  /* newline-joined text of every errsay() call, shown by the quiet-failure MessageBox */
static size_t g_err_len;
static BOOL g_redirected;         /* any std handle is a pipe/file: sampled in wmain before console acquisition */
static BOOL g_attached;           /* the process attached to the caller's terminal (text output is visible there) */
static BOOL g_ui_mute;            /* --check: read-only runs never show a dialog */

static void emit(HANDLE h, BOOL con, const wchar_t *s, size_t n)
{
    DWORD w;
    if (!h || h == INVALID_HANDLE_VALUE || n == 0) return;
    if (con) {
        WriteConsoleW(h, s, (DWORD)n, &w, NULL);
    } else {
        static char u8[MAXP * 4];
        int len = WideCharToMultiByte(CP_UTF8, 0, s, (int)n, u8, (int)sizeof u8, NULL, NULL);
        if (len > 0) WriteFile(h, u8, (DWORD)len, &w, NULL);
    }
}

static void vsay(HANDLE h, BOOL con, const wchar_t *prefix, const wchar_t *fmt, va_list ap)
{
    static wchar_t buf[MAXP];
    int n = 0;
    if (prefix) n = _snwprintf_s(buf, MAXP, _TRUNCATE, L"%ls", prefix);
    if (n < 0) n = 0;
    {
        int m = _vsnwprintf_s(buf + n, MAXP - (size_t)n, _TRUNCATE, fmt, ap);
        if (m < 0) m = (int)wcslen(buf + n);
        n += m;
    }
    emit(h, con, buf, (size_t)n);
}

static void say(const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsay(g_hout, g_out_con, NULL, fmt, ap);
    va_end(ap);
}

static void errsay(const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsay(g_herr, g_err_con, L"kntwr: error: ", fmt, ap);
    va_end(ap);
    /* Also keep the message for the quiet-failure MessageBox (a double-click run has nowhere else to show it). */
    va_start(ap, fmt);
    {
        wchar_t buf[MAXP];
        int n = _vsnwprintf_s(buf, MAXP, _TRUNCATE, fmt, ap);
        if (n > 0) {
            while (n && buf[n - 1] == L'\n') --n;
            if (g_err_len + 2 + (size_t)n >= sizeof g_err_text / sizeof g_err_text[0]) g_err_len = 0; /* keep the newest */
            if (g_err_len) g_err_text[g_err_len++] = L'\n';
            memcpy(g_err_text + g_err_len, buf, (size_t)n * sizeof(wchar_t));
            g_err_len += (size_t)n;
            g_err_text[g_err_len] = 0;
        }
    }
    va_end(ap);
}

/* KNTWR.exe is a Windows-subsystem executable (CMakeLists: /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup), so Windows never
   creates a console for it: no window can flash on a double-click or when a wrapper spawns it, and a caller that
   redirected stdout/stderr (pipe or file) gets exactly that output with no console touched.  The shipping no-argument
   run is fully quiet but never drops the caller's text: when the standard handles are an inherited terminal (a GUI
   process gets the handles without the attachment, and console writes are rejected without it), it attaches to that
   terminal only -- AttachConsole creates no window and never hides or detaches a shared terminal, and the inherited
   handles start working as-is; no handle is ever replaced.  AllocConsole (a window of our own) happens only for
   --console (development) with no terminal to attach to. */
static BOOL std_handle_usable(DWORD which)
{
    HANDLE h = GetStdHandle(which);
    return h && h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_UNKNOWN;
}

/* TRUE when a standard handle is a console device handle (FILE_TYPE_CHAR) that console APIs reject, i.e. the caller's
   console handle was inherited without console attachment.  GetConsoleMode on NUL also fails, so this also reports NUL;
   treating it as "needs attach" is harmless (attaching changes nothing visibly and no handle is replaced). */
static BOOL std_handle_inherited_console(DWORD which)
{
    HANDLE h = GetStdHandle(which);
    DWORD mode;
    return h && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_CHAR && !GetConsoleMode(h, &mode);
}

static void std_handle_from_console(DWORD which, const wchar_t *device)
{
    HANDLE h;
    if (std_handle_usable(which)) return;
    h = CreateFileW(device, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) SetStdHandle(which, h);
}

/* TRUE when any standard handle is redirected to a pipe or file: an automated/wrapper run.  Sampled before any console
   is acquired so the launcher's own attach/alloc cannot mask the caller's redirection. */
static BOOL std_redirected(void)
{
    static const DWORD which[3] = { STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE };
    int i;
    for (i = 0; i < 3; ++i) {
        HANDLE h = GetStdHandle(which[i]);
        DWORD t;
        if (!h || h == INVALID_HANDLE_VALUE) continue;
        t = GetFileType(h);
        if (t == FILE_TYPE_DISK || t == FILE_TYPE_PIPE) return TRUE;
    }
    return FALSE;
}

static void acquire_console(int console_mode) /* 1 = --console, 0 = default, -1 = --no-console */
{
    BOOL inherited_console = std_handle_inherited_console(STD_INPUT_HANDLE) ||
                             std_handle_inherited_console(STD_OUTPUT_HANDLE) ||
                             std_handle_inherited_console(STD_ERROR_HANDLE);
    if (console_mode < 0) return; /* --no-console: leave every handle and every console exactly as the caller left it */
    if (console_mode == 0) {
        /* Quiet default: attach to the caller's terminal only when its handles were inherited without the attachment
           (otherwise every text write would be dropped).  Never create a console of our own, never touch a handle. */
        if (inherited_console && AttachConsole(ATTACH_PARENT_PROCESS)) g_attached = TRUE;
        return;
    }
    if (!inherited_console && std_handle_usable(STD_OUTPUT_HANDLE) && std_handle_usable(STD_ERROR_HANDLE)) return;
    if (AttachConsole(ATTACH_PARENT_PROCESS)) g_attached = TRUE;
    else if (!AllocConsole()) return;
    std_handle_from_console(STD_INPUT_HANDLE, L"CONIN$");
    std_handle_from_console(STD_OUTPUT_HANDLE, L"CONOUT$");
    std_handle_from_console(STD_ERROR_HANDLE, L"CONOUT$");
}

static void init_console(void)
{
    DWORD mode;
    g_hout = GetStdHandle(STD_OUTPUT_HANDLE);
    g_herr = GetStdHandle(STD_ERROR_HANDLE);
    g_out_con = g_hout && g_hout != INVALID_HANDLE_VALUE && GetConsoleMode(g_hout, &mode);
    g_err_con = g_herr && g_herr != INVALID_HANDLE_VALUE && GetConsoleMode(g_herr, &mode);
}

static void win_message(DWORD e, wchar_t *out, size_t n)
{
    DWORD len = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, e, 0, out, (DWORD)n, NULL);
    while (len && (out[len - 1] == L'\r' || out[len - 1] == L'\n' || out[len - 1] == L' ')) out[--len] = 0;
    if (!len) _snwprintf_s(out, n, _TRUNCATE, L"Windows error");
}

/* "<what> failed: <message> (Win32 <code>)" on stderr. */
static void win_fail(const wchar_t *what, DWORD e)
{
    wchar_t m[512];
    win_message(e, m, 512);
    errsay(L"%ls failed: %ls (Win32 %lu)\n", what, m, (unsigned long)e);
}

/* ------------------------------------------------------------------------------------------------ run state */
typedef struct FileId {
    DWORD volume, hi, lo;
} FileId;

/* On-disk state of mss32.dll.  Only Napoleon.exe is required to be a supported image: the gameplay patch does not depend on the
   audio DLL, so an unrecognised or missing mss32.dll is reported loudly (console + receipt) and the in-memory audio patch is
   skipped; it is never silently labelled patched. */
enum { MSS_MISSING = 0, MSS_STOCK, MSS_UNKNOWN };
static const char *const k_mss_state_name[3] = { "missing", "stock", "unknown" };

typedef struct Options {
    wchar_t game[MAXP];
    wchar_t replay[MAXP];
    wchar_t receipt[MAXP];
    wchar_t tick_log[MAXP];
    BOOL tick_digest, tick_digest_end, soldier_ordered;
    uint32_t digest_sites;
    wchar_t timer_stream[MAXP];
    wchar_t sample_stream[MAXP];
    uint32_t mask;
    uint32_t workers;
    uint32_t profile_site;    /* 0 = sampler gated on the whole tick; else timed site index + 1 */
    BOOL steam, attribution, va_watch, render_diagnostics, unit_order_trace, crash_dumps;
    uint32_t observe_s;       /* 0 = until the game exits */
    uint32_t inject_timeout_s;
    BOOL validate_only;
    BOOL no_launch;         /* --no-launch: validate + save the resolved game folder, start nothing; no picker, no dialog */
    BOOL setup;             /* --setup: pick a game folder with the native picker, validate exe + DLL, save it, start nothing */
    BOOL allow_concurrent;
    BOOL focus;
    BOOL exit_game_after_observe;
} Options;

typedef struct DllInfo {
    uint32_t ts, size_of_image, checksum;
    uint32_t dir_rva, dir_size;
    uint32_t start_rva, stop_rva, state_rva, profile_rva, trace_rva, timer_rva, sample_rva, variant_bootstrap_rva;
} DllInfo;

typedef struct TickTrace {
    /* Two slots in one allocation: a partial remote read must not destroy the last complete copy. */
    kntwr_trace_storage copies[2];
    uint32_t current;
    BOOL have, finalized, analyzed;
    uint32_t count, first_tick, last_tick, duration[4], interval[4], over100, over150;
    uint32_t mod100[10], mod10[10], top[16], top_count;
    uint64_t duration_sum, manager_sum, ballistics_sum, path_sum;
    uint64_t site_sum[KNTWR_TIMED_SITES], site_calls[KNTWR_TIMED_SITES];
    uint32_t timed_ticks;
    int64_t remainder_sum;
    uint32_t scratch[KNTWR_TRACE_ENTRIES];
} TickTrace;

#define TICK_LOG_MAX_ENTRIES 200000u
typedef struct TickClockRow {
    kntwr_tick_clock sample;
    uint32_t tick, thread, wall_us, stage_us[KNTWR_CLOCK_STAGE_COUNT];
} TickClockRow;

typedef struct TickLog {
    TickClockRow *clocks;
    kntwr_clock_thread thread;
    uint8_t *entries; /* packed at the selected log stride */
    uint32_t count, capacity, written;
    uint64_t lost;
    BOOL failed;
    char *receipt_storage;
    size_t receipt_capacity;
} TickLog;

typedef struct Run {
    Options opt;
    UnitOrderCollector orders;
    wchar_t game_dir[MAXP];
    wchar_t exe_path[MAXP];
    wchar_t dll_path[MAXP];
    char exe_sha[65];
    char dll_sha[65];
    uint64_t exe_size, dll_size;
    FileId exe_id;
    BOOL exe_is_stock, gp_applied, gp_live_verified, mss32_applied;
    int mss32_state;
    char mss32_sha[65];
    uint64_t mss32_size;
    uint32_t mss32_base;
    kntwr_gp_report gp_rep, mss32_rep;
    HANDLE exe_file;   /* held share-read-only from validation until the game is set up: no swap/modify window */
    /* The creation-time reservation for the gameplay-patched child (kntwr_gameplay_patch.h): planned from the held source
       handle, attached through a scoped import wrapper, verified before patching, released by the remap exactly once. */
    kntwr_gp_reserve gp_rsv;
    kntwr_gp_reserve_report gp_rsv_rep;
    HANDLE dll_file;
    DllInfo dll;
    HANDLE proc;
    DWORD pid;
    FILETIME created;
    uint32_t exe_base, dll_base, state_addr;
    kntwr_config cfg;
    kntwr_status last;
    uint32_t crash_tag;   /* acknowledgement tag of the last crash_words state printed (see kntwr_runtime.h crash_words[31]) */
    BOOL have_status, ever_armed, ever_full, stop_requested, stop_confirmed;
    BOOL game_exited;
    DWORD game_exit;
    BOOL observation_complete, game_close_requested, game_terminated;
    DWORD game_close_windows, game_stop_error;
    uint64_t observed_ms, status_samples, battle_tick_advance;
    uint32_t active_generations, last_active_generation, battle_returns, battle_reactivations;
    uint32_t peak_workers, peak_storage_bytes, peak_retained_bytes;
    BOOL battle_active, waiting_after_active;
    BOOL remote_leaked;   /* a remote thread timed out; its memory is intentionally never freed */
    const wchar_t *outcome;
    FILETIME t_start;
    kntwr_profile_status profile;
    uint32_t *profile_arrays;
    BOOL have_profile;
    TickTrace *trace;
    TickLog tick_log;
    KntwrTimerCollector timer_stream;
    KntwrSampleCollector sample_stream;
    uint32_t overlay_words[KNTWR_OVERLAY_WORDS];
    struct OverlayMod {
        wchar_t name[64];
        uint32_t base, size;
        BOOL is_nv_umd;
        BOOL splits_low_hole;
    } overlay_mods[32];
    unsigned overlay_mod_count;
    BOOL have_overlay;
} Run;

static Run g_run;
static volatile LONG g_stop;

static BOOL attribution_enabled(const Run *r)
{
    return (r->cfg.scheduling_flags & KNTWR_ATTRIBUTION) || (r->cfg.enabled_mask & KNTWR_PROFILE);
}

static BOOL overlay_requested(const Run *r)
{
    wchar_t value[2];
    return attribution_enabled(r) || r->opt.va_watch ||
           (GetEnvironmentVariableW(L"KNTWR_MEMORY_TRACE", value, 2) == 1 && value[0] == L'1');
}

static BOOL WINAPI ctrl_handler(DWORD type)
{
    switch (type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
        InterlockedExchange(&g_stop, 1);
        return TRUE;
    default:
        return FALSE;
    }
}

/* ------------------------------------------------------------------------------------------------ small helpers */
static void hex(const uint8_t *b, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; ++i) {
        out[2 * i] = d[b[i] >> 4];
        out[2 * i + 1] = d[b[i] & 15];
    }
    out[2 * n] = 0;
}

static const wchar_t *phase_name(uint32_t p)
{
    switch (p) {
    case KNTWR_IDLE: return L"IDLE";
    case KNTWR_VERIFYING: return L"VERIFYING";
    case KNTWR_WAITING_BATTLE: return L"WAITING_BATTLE";
    case KNTWR_ACTIVATING: return L"ACTIVATING";
    case KNTWR_ACTIVE: return L"ACTIVE";
    case KNTWR_RESTORING: return L"RESTORING";
    case KNTWR_FAILED: return L"FAILED";
    case KNTWR_STOPPED: return L"STOPPED";
    default: return L"UNKNOWN";
    }
}

static const struct { uint32_t bit; const wchar_t *name; const char *jname; } k_features[] = {
    { KNTWR_AI_ASYNC, L"ai", "ai" },
    { KNTWR_BATCH64, L"batch64", "batch64" },
    { KNTWR_VISUAL, L"visual", "visual" },
    { KNTWR_COLLIDE, L"collide", "collide" },
    { KNTWR_PROFILE, L"profile", "profile" },
    { KNTWR_LOCO, L"loco", "loco" },
    { KNTWR_CAVALRY_ORBIT, L"cavalry_orbit", "cavalry_orbit" },
    { KNTWR_SOLDIER_TAIL, L"soldier_tail", "soldier_tail" },
    { KNTWR_CLOTH_STREAM_REUSE, L"cloth-stream-reuse", "cloth-stream-reuse" },
    { KNTWR_EFFECT_ERASE, L"effect-erase", "effect-erase" },
    { KNTWR_IMPOSTOR_STREAM_REUSE, L"impostor-stream-reuse", "impostor-stream-reuse" },
    { KNTWR_ACTOR_FRAME, L"actor-frame", "actor-frame" },
    { KNTWR_EFFECT_COMPACT, L"effect-compact", "effect-compact" },
    { KNTWR_FAR_CULL, L"far-cull", "far-cull" },
};
#define NFEATURES (sizeof k_features / sizeof k_features[0])

static void mask_str(uint32_t m, wchar_t *out, size_t n)
{
    size_t i, used = 0;
    out[0] = 0;
    for (i = 0; i < NFEATURES; ++i) {
        if (m & k_features[i].bit) {
            int w = _snwprintf_s(out + used, n - used, _TRUNCATE, L"%ls%ls", used ? L"," : L"", k_features[i].name);
            if (w < 0) return;
            used += (size_t)w;
        }
    }
    if (!used) _snwprintf_s(out, n, _TRUNCATE, L"none");
}

static uint64_t now_ms(void) { return GetTickCount64(); }

static BOOL file_id_handle(HANDLE h, FileId *id)
{
    BY_HANDLE_FILE_INFORMATION i;
    if (!GetFileInformationByHandle(h, &i)) return FALSE;
    id->volume = i.dwVolumeSerialNumber;
    id->hi = i.nFileIndexHigh;
    id->lo = i.nFileIndexLow;
    return TRUE;
}

static BOOL file_id_path(const wchar_t *path, FileId *id)
{
    BOOL ok;
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = file_id_handle(h, id);
    CloseHandle(h);
    return ok;
}

static BOOL same_id(const FileId *a, const FileId *b) { return a->volume == b->volume && a->hi == b->hi && a->lo == b->lo; }

static BOOL read_at(HANDLE h, uint64_t off, void *buf, DWORD len)
{
    OVERLAPPED ov;
    DWORD got = 0;
    memset(&ov, 0, sizeof ov);
    ov.Offset = (DWORD)(off & 0xFFFFFFFFu);
    ov.OffsetHigh = (DWORD)(off >> 32);
    if (!ReadFile(h, buf, len, &got, &ov)) return FALSE;
    return got == len;
}

/* SHA-256 of the whole file through one reusable 256 KiB buffer (no whole-file allocation). */
static BOOL sha256_handle(HANDLE h, char out_hex[65], uint64_t *size_out, DWORD *win_err, NTSTATUS *nt_err)
{
    static uint8_t iobuf[256 * 1024];
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    uint8_t *obj = NULL, digest[32];
    DWORD objlen = 0, cb = 0, got;
    LARGE_INTEGER zero;
    uint64_t total = 0;
    NTSTATUS st;
    BOOL ok = FALSE;

    *win_err = 0;
    *nt_err = 0;
    zero.QuadPart = 0;
    if (!SetFilePointerEx(h, zero, NULL, FILE_BEGIN)) { *win_err = GetLastError(); return FALSE; }
    st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (st < 0) { *nt_err = st; return FALSE; }
    st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objlen, sizeof objlen, &cb, 0);
    if (st < 0) { *nt_err = st; goto done; }
    obj = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, objlen);
    if (!obj) { *win_err = ERROR_OUTOFMEMORY; goto done; }
    st = BCryptCreateHash(alg, &hash, obj, objlen, NULL, 0, 0);
    if (st < 0) { *nt_err = st; goto done; }
    for (;;) {
        if (!ReadFile(h, iobuf, sizeof iobuf, &got, NULL)) { *win_err = GetLastError(); goto done; }
        if (got == 0) break;
        st = BCryptHashData(hash, iobuf, got, 0);
        if (st < 0) { *nt_err = st; goto done; }
        total += got;
    }
    st = BCryptFinishHash(hash, digest, sizeof digest, 0);
    if (st < 0) { *nt_err = st; goto done; }
    hex(digest, sizeof digest, out_hex);
    *size_out = total;
    ok = TRUE;
done:
    if (hash) BCryptDestroyHash(hash);
    if (obj) HeapFree(GetProcessHeap(), 0, obj);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static void report_hash_failure(const wchar_t *what, DWORD we, NTSTATUS ne)
{
    if (ne < 0) errsay(L"hashing %ls failed: BCrypt status 0x%08lX\n", what, (unsigned long)ne);
    else win_fail(what, we);
}

/* ------------------------------------------------------------------------------------------------ PE validation */
static const wchar_t *check_pe32_header(const uint8_t *b, size_t n, BOOL want_dll, const IMAGE_NT_HEADERS32 **nt_out)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS32 *nt;
    if (n < sizeof *dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return L"missing MZ header";
    if (dos->e_lfanew < 0 || (size_t)dos->e_lfanew + sizeof *nt > n) return L"PE header offset out of range";
    nt = (const IMAGE_NT_HEADERS32 *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return L"missing PE signature";
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386) return L"not an x86 (i386) image";
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return L"not a PE32 image";
    if (want_dll && !(nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) return L"not a DLL";
    if (!want_dll && (nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) return L"is a DLL, not an executable";
    if (!(nt->FileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)) return L"not an executable image";
    *nt_out = nt;
    return NULL;
}

typedef const uint8_t *(*rva_fn)(void *ctx, uint32_t rva, uint32_t len);

/* Finds the named, non-forwarded exports; names and rvas have n entries each. */
static const wchar_t *find_exports(rva_fn f, void *ctx, uint32_t dir_rva, uint32_t dir_size, const char *const *names,
                                   size_t n, uint32_t *rvas)
{
    const IMAGE_EXPORT_DIRECTORY *d;
    const uint8_t *nm, *ords, *funcs;
    uint32_t i;
    size_t k, found = 0;
    if (!dir_rva || dir_size < sizeof *d) return L"no export directory";
    d = (const IMAGE_EXPORT_DIRECTORY *)f(ctx, dir_rva, sizeof *d);
    if (!d) return L"export directory is not readable";
    if (d->NumberOfNames == 0 || d->NumberOfNames > 65536 || d->NumberOfFunctions == 0 || d->NumberOfFunctions > 65536)
        return L"export directory counts are invalid";
    nm = f(ctx, d->AddressOfNames, d->NumberOfNames * 4u);
    ords = f(ctx, d->AddressOfNameOrdinals, d->NumberOfNames * 2u);
    funcs = f(ctx, d->AddressOfFunctions, d->NumberOfFunctions * 4u);
    if (!nm || !ords || !funcs) return L"export tables are not contained in the readable export data";
    for (k = 0; k < n; ++k) rvas[k] = 0;
    for (i = 0; i < d->NumberOfNames; ++i) {
        uint32_t name_rva;
        uint16_t ord;
        memcpy(&name_rva, nm + 4u * i, 4);
        memcpy(&ord, ords + 2u * i, 2);
        for (k = 0; k < n; ++k) {
            size_t l = strlen(names[k]) + 1;
            const uint8_t *s;
            if (rvas[k]) continue;
            s = f(ctx, name_rva, (uint32_t)l);
            if (s && memcmp(s, names[k], l) == 0) {
                uint32_t rva;
                if (ord >= d->NumberOfFunctions) return L"export ordinal out of range";
                memcpy(&rva, funcs + 4u * ord, 4);
                if (rva >= dir_rva && rva < dir_rva + dir_size) return L"a required export is a forwarder";
                if (!rva) return L"a required export has no address";
                rvas[k] = rva;
                ++found;
            }
        }
    }
    return found == n ? NULL : L"a required export is missing";
}

static const char *const k_export_names[] = { "kntwr_start", "kntwr_stop", "kntwr_state", "kntwr_profile", "kntwr_trace", "kntwr_variant_bootstrap" };

typedef struct LocalCtx {
    const uint8_t *v;
    size_t n;
    const IMAGE_SECTION_HEADER *sec;
    unsigned nsec;
    uint32_t hdr_size;
} LocalCtx;

static const uint8_t *local_rva(void *c, uint32_t rva, uint32_t len)
{
    const LocalCtx *x = (const LocalCtx *)c;
    unsigned i;
    if ((uint64_t)rva + len <= x->hdr_size) return (uint64_t)rva + len <= x->n ? x->v + rva : NULL;
    for (i = 0; i < x->nsec; ++i) {
        const IMAGE_SECTION_HEADER *s = &x->sec[i];
        uint32_t lim = s->SizeOfRawData;
        if (s->Misc.VirtualSize && s->Misc.VirtualSize < lim) lim = s->Misc.VirtualSize;
        if (rva >= s->VirtualAddress && (uint64_t)rva + len <= (uint64_t)s->VirtualAddress + lim) {
            uint64_t off = (uint64_t)s->PointerToRawData + (rva - s->VirtualAddress);
            return off + len <= x->n ? x->v + off : NULL;
        }
    }
    return NULL;
}

static const IMAGE_SECTION_HEADER *section_of(const LocalCtx *x, uint32_t rva)
{
    unsigned i;
    for (i = 0; i < x->nsec; ++i) {
        const IMAGE_SECTION_HEADER *s = &x->sec[i];
        uint32_t ext = s->Misc.VirtualSize > s->SizeOfRawData ? s->Misc.VirtualSize : s->SizeOfRawData;
        if (rva >= s->VirtualAddress && rva < s->VirtualAddress + ext) return s;
    }
    return NULL;
}

static const wchar_t *parse_dll_view(const uint8_t *v, size_t n, DllInfo *out)
{
    const IMAGE_NT_HEADERS32 *nt;
    const wchar_t *why;
    const IMAGE_DATA_DIRECTORY *ed;
    LocalCtx x;
    uint32_t rvas[_countof(k_export_names)], timer_rva = 0, sample_rva = 0;
    const IMAGE_SECTION_HEADER *s;
    size_t sec_end;

    why = check_pe32_header(v, n, TRUE, &nt);
    if (why) return why;
    x.v = v;
    x.n = n;
    x.hdr_size = nt->OptionalHeader.SizeOfHeaders;
    x.nsec = nt->FileHeader.NumberOfSections;
    x.sec = (const IMAGE_SECTION_HEADER *)((const uint8_t *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    sec_end = (size_t)((const uint8_t *)x.sec - v) + (size_t)x.nsec * sizeof(IMAGE_SECTION_HEADER);
    if (sec_end > n) return L"section table is out of range";
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) return L"no export directory";
    ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    why = find_exports(local_rva, &x, ed->VirtualAddress, ed->Size, k_export_names, _countof(k_export_names), rvas);
    if (why) return why;
    s = section_of(&x, rvas[0]);
    if (!s || !(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) return L"kntwr_start is not in an executable section";
    s = section_of(&x, rvas[1]);
    if (!s || !(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) return L"kntwr_stop is not in an executable section";
    s = section_of(&x, rvas[5]);
    if (!s || !(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) return L"kntwr_variant_bootstrap is not in an executable section";
    s = section_of(&x, rvas[2]);
    if (!s || (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) || !(s->Characteristics & IMAGE_SCN_MEM_READ))
        return L"kntwr_state is not in a readable data section";
    {
        uint32_t ext = s->Misc.VirtualSize > s->SizeOfRawData ? s->Misc.VirtualSize : s->SizeOfRawData;
        if ((uint64_t)rvas[2] + sizeof(kntwr_status) > (uint64_t)s->VirtualAddress + ext)
            return L"kntwr_state is smaller than the kntwr_status ABI";
    }
    s = section_of(&x, rvas[3]);
    if (!s || (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) || !(s->Characteristics & IMAGE_SCN_MEM_READ))
        return L"kntwr_profile is not in a readable data section";
    {
        uint32_t ext = s->Misc.VirtualSize > s->SizeOfRawData ? s->Misc.VirtualSize : s->SizeOfRawData;
        if ((uint64_t)rvas[3] + sizeof(kntwr_profile_status) > (uint64_t)s->VirtualAddress + ext)
            return L"kntwr_profile is smaller than the profile ABI";
    }
    s = section_of(&x, rvas[4]);
    if (!s || (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) || !(s->Characteristics & IMAGE_SCN_MEM_READ))
        return L"kntwr_trace is not in a readable data section";
    {
        uint32_t ext = s->Misc.VirtualSize > s->SizeOfRawData ? s->Misc.VirtualSize : s->SizeOfRawData;
        const size_t bytes = sizeof(kntwr_trace_storage);
        if ((uint64_t)rvas[4] + bytes > (uint64_t)s->VirtualAddress + ext ||
            (uint64_t)rvas[4] + bytes > nt->OptionalHeader.SizeOfImage)
            return L"kntwr_trace is smaller than the trace ABI";
    }
    {
        static const char *const timer_name[1] = { "kntwr_timers_v9" };
        uint32_t optional[1];
        const wchar_t *timer_why = find_exports(local_rva, &x, ed->VirtualAddress, ed->Size, timer_name, 1, optional);
        if (timer_why && wcscmp(timer_why, L"a required export is missing") != 0) return timer_why;
        if (!timer_why) {
            uint32_t ext;
            timer_rva = optional[0];
            s = section_of(&x, timer_rva);
            if (!s || (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) || !(s->Characteristics & IMAGE_SCN_MEM_READ))
                return L"kntwr_timers_v9 is not in a readable data section";
            ext = s->Misc.VirtualSize > s->SizeOfRawData ? s->Misc.VirtualSize : s->SizeOfRawData;
            if ((uint64_t)timer_rva + KNTWR_TIMER_RING_BYTES > (uint64_t)s->VirtualAddress + ext ||
                (uint64_t)timer_rva + KNTWR_TIMER_RING_BYTES > nt->OptionalHeader.SizeOfImage)
                return L"kntwr_timers_v9 is smaller than the frozen ABI9 ring";
        }
    }
    {
        static const char *const sample_name[1] = { "kntwr_samples_v1" };
        uint32_t optional[1];
        const wchar_t *sample_why = find_exports(local_rva, &x, ed->VirtualAddress, ed->Size, sample_name, 1, optional);
        if (sample_why && wcscmp(sample_why, L"a required export is missing") != 0) return sample_why;
        if (!sample_why) {
            uint32_t ext;
            sample_rva = optional[0];
            s = section_of(&x, sample_rva);
            if (!s || (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) || !(s->Characteristics & IMAGE_SCN_MEM_READ))
                return L"kntwr_samples_v1 is not in a readable data section";
            ext = s->Misc.VirtualSize > s->SizeOfRawData ? s->Misc.VirtualSize : s->SizeOfRawData;
            if ((uint64_t)sample_rva + KNTWR_NTS1_TRAILER_BYTES > (uint64_t)s->VirtualAddress + ext ||
                (uint64_t)sample_rva + KNTWR_NTS1_TRAILER_BYTES > nt->OptionalHeader.SizeOfImage)
                return L"kntwr_samples_v1 is smaller than the frozen NTS1 ring";
        }
    }
    out->ts = nt->FileHeader.TimeDateStamp;
    out->size_of_image = nt->OptionalHeader.SizeOfImage;
    out->checksum = nt->OptionalHeader.CheckSum;
    out->dir_rva = ed->VirtualAddress;
    out->dir_size = ed->Size;
    out->start_rva = rvas[0];
    out->stop_rva = rvas[1];
    out->state_rva = rvas[2];
    out->profile_rva = rvas[3];
    out->trace_rva = rvas[4];
    out->timer_rva = timer_rva;
    out->sample_rva = sample_rva;
    out->variant_bootstrap_rva = rvas[5];
    return NULL;
}

static const wchar_t *parse_dll_guarded(const uint8_t *v, size_t n, DllInfo *out)
{
    const wchar_t *why;
    __try {
        why = parse_dll_view(v, n, out);
    } __except (GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        why = L"I/O error while reading the file mapping";
    }
    return why;
}

/* ------------------------------------------------------------------------------------------------ path helpers */
static void join_path(wchar_t *out, const wchar_t *dir, const wchar_t *leaf)
{
    size_t n = wcslen(dir);
    _snwprintf_s(out, MAXP, _TRUNCATE, L"%ls%ls%ls", dir, (n && dir[n - 1] != L'\\') ? L"\\" : L"", leaf);
}

static BOOL dir_exists(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static void trim_input(wchar_t *s)
{
    size_t n = wcslen(s), b = 0;
    while (n && (s[n - 1] == L'\r' || s[n - 1] == L'\n' || s[n - 1] == L' ' || s[n - 1] == L'\t')) s[--n] = 0;
    while (s[b] == L' ' || s[b] == L'\t') ++b;
    if (b) memmove(s, s + b, (n - b + 1) * sizeof(wchar_t));
    n = wcslen(s);
    if (n >= 2 && s[0] == L'"' && s[n - 1] == L'"') {
        memmove(s, s + 1, (n - 2) * sizeof(wchar_t));
        s[n - 2] = 0;
    }
}

/* Resolves the user's text to a directory: a directory, or a path to a file inside it (e.g. the Napoleon.exe itself). */
static BOOL resolve_game_dir(const wchar_t *in, wchar_t *out)
{
    wchar_t full[MAXP];
    DWORD n = GetFullPathNameW(in, MAXP, full, NULL), a;
    size_t len;
    if (n == 0 || n >= MAXP) return FALSE;
    a = GetFileAttributesW(full);
    if (a == INVALID_FILE_ATTRIBUTES) return FALSE;
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) {
        wchar_t *slash = wcsrchr(full, L'\\');
        if (!slash) return FALSE;
        *slash = 0;
    }
    len = wcslen(full);
    while (len > 3 && full[len - 1] == L'\\') full[--len] = 0;
    if (!dir_exists(full)) return FALSE;
    wcscpy_s(out, MAXP, full);
    return TRUE;
}

/* ------------------------------------------------------------------------------------------------ game validation */
static BOOL validate_game(Run *r)
{
    uint8_t hdr[1024];
    const IMAGE_NT_HEADERS32 *nt;
    const wchar_t *why;
    DWORD we;
    NTSTATUS ne;
    const IMAGE_DOS_HEADER *dos;
    uint8_t pe[512];
    DWORD e;

    join_path(r->exe_path, r->game_dir, GAME_EXE_NAME);
    r->exe_file = CreateFileW(r->exe_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (r->exe_file == INVALID_HANDLE_VALUE) {
        e = GetLastError();
        r->exe_file = NULL;
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
            errsay(L"%ls was not found in \"%ls\". Select the folder that contains the Steam Napoleon.exe.\n", GAME_EXE_NAME, r->game_dir);
        else win_fail(L"opening Napoleon.exe for reading", e);
        return FALSE;
    }
    if (!read_at(r->exe_file, 0, hdr, sizeof hdr)) {
        win_fail(L"reading the Napoleon.exe header", GetLastError());
        return FALSE;
    }
    dos = (const IMAGE_DOS_HEADER *)hdr;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) {
        errsay(L"\"%ls\" is not a Windows executable.\n", r->exe_path);
        return FALSE;
    }
    if (!read_at(r->exe_file, (uint64_t)dos->e_lfanew, pe, sizeof pe)) {
        win_fail(L"reading the Napoleon.exe PE header", GetLastError());
        return FALSE;
    }
    /* check_pe32_header expects the DOS header at offset 0: build a compact view in hdr with e_lfanew relocated. */
    {
        IMAGE_DOS_HEADER fake;
        uint8_t view[sizeof(IMAGE_DOS_HEADER) + sizeof pe];
        memset(&fake, 0, sizeof fake);
        fake.e_magic = IMAGE_DOS_SIGNATURE;
        fake.e_lfanew = (LONG)sizeof fake;
        memcpy(view, &fake, sizeof fake);
        memcpy(view + sizeof fake, pe, sizeof pe);
        why = check_pe32_header(view, sizeof view, FALSE, &nt);
        if (why) {
            errsay(L"\"%ls\" is not a supported x86 PE32 executable: %ls.\n", r->exe_path, why);
            return FALSE;
        }
        if (((const IMAGE_NT_HEADERS32 *)(view + sizeof fake))->OptionalHeader.ImageBase != 0x400000u) {
            errsay(L"\"%ls\" has unexpected preferred image base 0x%08lX (supported: 0x00400000).\n", r->exe_path,
                   (unsigned long)((const IMAGE_NT_HEADERS32 *)(view + sizeof fake))->OptionalHeader.ImageBase);
            return FALSE;
        }
    }
    if (!file_id_handle(r->exe_file, &r->exe_id)) {
        win_fail(L"querying Napoleon.exe file identity", GetLastError());
        return FALSE;
    }
    say(L"Hashing %ls ...\n", r->exe_path);
    if (!sha256_handle(r->exe_file, r->exe_sha, &r->exe_size, &we, &ne)) {
        report_hash_failure(L"Napoleon.exe", we, ne);
        return FALSE;
    }
    if (_stricmp(r->exe_sha, KNTWR_STOCK_IMAGE_SHA256) == 0) {
        r->exe_is_stock = TRUE;
        say(L"Napoleon.exe: stock (gameplay patch applied in memory; x86 PE32, %I64u bytes, SHA-256 match).\n",
            (unsigned long long)r->exe_size);
    } else {
        wchar_t got[65], want_s[65];
        MultiByteToWideChar(CP_ACP, 0, r->exe_sha, -1, got, 65);
        MultiByteToWideChar(CP_ACP, 0, KNTWR_STOCK_IMAGE_SHA256, -1, want_s, 65);
        errsay(L"\"%ls\" is not a supported Napoleon.exe.\n  size   : %I64u bytes\n  sha256 : %ls\n  stock  : %ls\n"
               L"Only the stock Steam executable is supported. Restore it with Steam > Properties > Installed Files > Verify integrity of game files.\n"
               L"The game files were not modified.\n",
               r->exe_path, (unsigned long long)r->exe_size, got, want_s);
        return FALSE;
    }
    {
        wchar_t mpath[MAXP];
        HANDLE mf;
        join_path(mpath, r->game_dir, L"mss32.dll");
        r->mss32_state = MSS_MISSING;
        mf = CreateFileW(mpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (mf == INVALID_HANDLE_VALUE) {
            say(L"mss32.dll: not readable at \"%ls\" (Win32 %lu); the in-memory audio patch will be skipped.\n", mpath, (unsigned long)GetLastError());
        } else {
            r->mss32_state = MSS_UNKNOWN;
            if (!sha256_handle(mf, r->mss32_sha, &r->mss32_size, &we, &ne)) {
                r->mss32_sha[0] = 0;
                say(L"mss32.dll: hashing failed; treated as unknown, the in-memory audio patch will be skipped.\n");
            } else if (_stricmp(r->mss32_sha, KNTWR_STOCK_MSS32_SHA256) == 0) {
                r->mss32_state = MSS_STOCK;
                say(L"mss32.dll: stock (audio DSP patch applied in memory; %I64u bytes, SHA-256 match).\n", (unsigned long long)r->mss32_size);
            } else {
                wchar_t got[65];
                MultiByteToWideChar(CP_ACP, 0, r->mss32_sha, -1, got, 65);
                say(L"mss32.dll: UNKNOWN (%I64u bytes, sha256 %ls; not the supported stock build). The in-memory audio patch is skipped.\n",
                    (unsigned long long)r->mss32_size, got);
            }
            CloseHandle(mf);
        }
    }
    return TRUE;
}

static BOOL validate_runtime(Run *r)
{
    wchar_t self[MAXP];
    wchar_t *slash;
    HANDLE map = NULL;
    const uint8_t *view = NULL;
    LARGE_INTEGER sz;
    const wchar_t *why;
    DWORD we;
    NTSTATUS ne;
    BOOL ok = FALSE;

    if (GetModuleFileNameW(NULL, self, MAXP) == 0 || GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        win_fail(L"locating KNTWR.exe", GetLastError());
        return FALSE;
    }
    slash = wcsrchr(self, L'\\');
    if (!slash) { errsay(L"cannot derive the launcher directory from \"%ls\".\n", self); return FALSE; }
    slash[1] = 0;
    join_path(r->dll_path, self, RUNTIME_DLL_NAME);
    r->dll_file = CreateFileW(r->dll_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (r->dll_file == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        r->dll_file = NULL;
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
            errsay(L"runtime DLL \"%ls\" was not found next to KNTWR.exe.\n", r->dll_path);
        else win_fail(L"opening the runtime DLL", e);
        return FALSE;
    }
    if (!GetFileSizeEx(r->dll_file, &sz) || sz.QuadPart < 1024 || sz.QuadPart > 0x7FFFFFFF) {
        errsay(L"runtime DLL \"%ls\" has an invalid size.\n", r->dll_path);
        return FALSE;
    }
    map = CreateFileMappingW(r->dll_file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!map) { win_fail(L"mapping the runtime DLL", GetLastError()); return FALSE; }
    view = (const uint8_t *)MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    if (!view) { win_fail(L"mapping a view of the runtime DLL", GetLastError()); CloseHandle(map); return FALSE; }
    why = parse_dll_guarded(view, (size_t)sz.QuadPart, &r->dll);
    UnmapViewOfFile(view);
    CloseHandle(map);
    if (why) {
        errsay(L"runtime DLL \"%ls\" is not usable: %ls.\n", r->dll_path, why);
        return FALSE;
    }
    if (!sha256_handle(r->dll_file, r->dll_sha, &r->dll_size, &we, &ne)) {
        report_hash_failure(L"the runtime DLL", we, ne);
        return FALSE;
    }
    say(L"Runtime DLL verified: %ls (x86 DLL; kntwr_start/kntwr_stop/kntwr_state exported; %I64u bytes).\n", r->dll_path,
        (unsigned long long)r->dll_size);
    ok = TRUE;
    return ok;
}

/* ------------------------------------------------------------------------------------------------ process helpers */
typedef BOOL (*mod_cb)(const MODULEENTRY32W *me, void *ctx);

/* 1 = callback stopped the walk, 0 = walk completed, -1 = enumeration failed (*err set). */
static int module_walk(DWORD pid, mod_cb cb, void *ctx, DWORD *err)
{
    HANDLE snap = INVALID_HANDLE_VALUE;
    MODULEENTRY32W me;
    int tries, rc = 0;
    for (tries = 0; tries < 100; ++tries) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(10);
    }
    if (snap == INVALID_HANDLE_VALUE) { *err = GetLastError(); return -1; }
    me.dwSize = sizeof me;
    if (!Module32FirstW(snap, &me)) {
        *err = GetLastError();
        CloseHandle(snap);
        return -1;
    }
    do {
        if (cb(&me, ctx)) { rc = 1; break; }
    } while (Module32NextW(snap, &me));
    CloseHandle(snap);
    return rc;
}

typedef struct ReadyScan {
    unsigned count;
    BOOL first_seen, has_kernel32, has_user32;
    uint32_t main_base;
    wchar_t main_path[MAXP];
} ReadyScan;

static BOOL ready_cb(const MODULEENTRY32W *me, void *c)
{
    ReadyScan *s = (ReadyScan *)c;
    if (!s->first_seen) {
        s->first_seen = TRUE;
        s->main_base = (uint32_t)(uintptr_t)me->modBaseAddr;
        wcsncpy_s(s->main_path, MAXP, me->szExePath, _TRUNCATE);
    }
    if (_wcsicmp(me->szModule, L"kernel32.dll") == 0) s->has_kernel32 = TRUE;
    if (_wcsicmp(me->szModule, L"user32.dll") == 0) s->has_user32 = TRUE;
    ++s->count;
    return FALSE;
}

typedef struct NameFind {
    const wchar_t *name;
    uint32_t base, size;
    wchar_t path[MAXP];
} NameFind;

static BOOL name_cb(const MODULEENTRY32W *me, void *c)
{
    NameFind *f = (NameFind *)c;
    if (_wcsicmp(me->szModule, f->name) != 0) return FALSE;
    f->base = (uint32_t)(uintptr_t)me->modBaseAddr;
    f->size = me->modBaseSize;
    wcsncpy_s(f->path, MAXP, me->szExePath, _TRUNCATE);
    return TRUE;
}

static BOOL process_alive(HANDLE p) { return WaitForSingleObject(p, 0) == WAIT_TIMEOUT; }

static BOOL remote_read(HANDLE p, uint32_t addr, void *buf, SIZE_T len)
{
    SIZE_T got = 0;
    return ReadProcessMemory(p, (LPCVOID)(uintptr_t)addr, buf, len, &got) && got == len;
}

typedef struct RemoteIdent {
    uint32_t ts, size_of_image, checksum, dir_rva, dir_size;
    uint16_t characteristics;
} RemoteIdent;
static BOOL path_starts_icase(const wchar_t *p, const wchar_t *prefix)
{
    size_t n = wcslen(prefix);
    return _wcsnicmp(p, prefix, n) == 0;
}

static BOOL is_nv_umd_module(const wchar_t *name, const wchar_t *path)
{
    if (_wcsicmp(name, L"nvd3dum.dll") == 0 || _wcsicmp(name, L"nvgpucomp32.dll") == 0 ||
        _wcsicmp(name, L"nvppe.dll") == 0 || _wcsicmp(name, L"NvMemMapStorage.dll") == 0 ||
        _wcsicmp(name, L"nvldumd.dll") == 0 || _wcsicmp(name, L"nvoglv32.dll") == 0 ||
        _wcsicmp(name, L"nvwgf2um.dll") == 0)
        return TRUE;
    if (wcsstr(path, L"\\DriverStore\\") || wcsstr(path, L"\\driverstore\\")) {
        if (_wcsnicmp(name, L"nv", 2) == 0) return TRUE;
    }
    return FALSE;
}

static BOOL is_foreign_hook_module(const Run *r, const wchar_t *name, const wchar_t *path)
{
    if (_wcsicmp(name, GAME_EXE_NAME) == 0 || _wcsicmp(name, RUNTIME_DLL_NAME) == 0) return FALSE;
    if (_wcsicmp(path, r->exe_path) == 0 || _wcsicmp(path, r->dll_path) == 0) return FALSE;
    if (r->game_dir[0] && path_starts_icase(path, r->game_dir)) return FALSE;
    if (is_nv_umd_module(name, path)) return FALSE;
    if (_wcsicmp(name, L"RTSSHooks.dll") == 0 || _wcsicmp(name, L"nvspcap.dll") == 0 ||
        _wcsicmp(name, L"gameoverlayrenderer.dll") == 0 || _wcsicmp(name, L"DiscordHook.dll") == 0 ||
        _wcsicmp(name, L"graphics-hook32.dll") == 0 || _wcsicmp(name, L"fraps32.dll") == 0)
        return TRUE;
    if (path_starts_icase(path, L"C:\\Windows\\SysWOW64\\") ||
        path_starts_icase(path, L"C:\\Windows\\System32\\") ||
        path_starts_icase(path, L"C:\\Windows\\WinSxS\\"))
        return FALSE;
    return TRUE;
}

static BOOL overlay_mod_cb(const MODULEENTRY32W *me, void *c)
{
    Run *r = (Run *)c;
    uint32_t base = (uint32_t)(uintptr_t)me->modBaseAddr;
    uint32_t size = me->modBaseSize;
    BOOL nv_umd = is_nv_umd_module(me->szModule, me->szExePath);
    BOOL foreign_hook = !nv_umd && is_foreign_hook_module(r, me->szModule, me->szExePath);
    ++r->overlay_words[KNTWR_OVL_TOTAL_MODULES];
    if (!nv_umd && !foreign_hook) return FALSE;
    /* A foreign or non-ASLR hook DLL mapped below tbb.dll (0x10000000) splits the lower-256 MiB hole between Napoleon.exe/tbbmalloc.dll and tbb.dll. */
    {
        BOOL splits_low = (base >= 0x01580000u && base < 0x10000000u);
        if (splits_low) ++r->overlay_words[KNTWR_OVL_SPLITS_LOW_HOLE_COUNT];
        if (nv_umd) {
            ++r->overlay_words[KNTWR_OVL_NV_UMD_MODULES];
            r->overlay_words[KNTWR_OVL_NV_UMD_IMAGE_BYTES] += size;
        } else {
            ++r->overlay_words[KNTWR_OVL_FOREIGN_HOOK_MODULES];
            r->overlay_words[KNTWR_OVL_FOREIGN_HOOK_IMAGE_BYTES] += size;
        }
        if (_wcsicmp(me->szModule, L"RTSSHooks.dll") == 0) {
            r->overlay_words[KNTWR_OVL_RTSS_BASE] = base;
            r->overlay_words[KNTWR_OVL_RTSS_SIZE] = size;
        } else if (_wcsicmp(me->szModule, L"nvspcap.dll") == 0) {
            r->overlay_words[KNTWR_OVL_NVSPCAP_BASE] = base;
            r->overlay_words[KNTWR_OVL_NVSPCAP_SIZE] = size;
        } else if (_wcsicmp(me->szModule, L"gameoverlayrenderer.dll") == 0) {
            r->overlay_words[KNTWR_OVL_STEAM_OVERLAY_BASE] = base;
            r->overlay_words[KNTWR_OVL_STEAM_OVERLAY_SIZE] = size;
        }
        if (r->overlay_mod_count < 32u) {
            struct OverlayMod *m = &r->overlay_mods[r->overlay_mod_count++];
            wcsncpy_s(m->name, 64, me->szModule, _TRUNCATE);
            m->base = base;
            m->size = size;
            m->is_nv_umd = nv_umd;
            m->splits_low_hole = splits_low;
        }
    }
    return FALSE;
}

typedef LONG (NTAPI *pfn_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void scan_overlay_threads(Run *r)
{
    HANDLE snap;
    THREADENTRY32 te;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pfn_NtQueryInformationThread qit = ntdll ? (pfn_NtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread") : NULL;
    uint32_t nv_threads = 0, nv_stack_bytes = 0;
    if (!r->pid) return;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    te.dwSize = sizeof te;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != r->pid) continue;
            HANDLE th = OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT, FALSE, te.th32ThreadID);
            if (!th) th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
            if (th) {
                PVOID start_addr = NULL;
                BOOL is_nv = FALSE;
                if (qit && qit(th, 9 /* ThreadQuerySetWin32StartAddress */, &start_addr, sizeof start_addr, NULL) == 0 && start_addr) {
                    uint32_t sa = (uint32_t)(uintptr_t)start_addr;
                    unsigned i;
                    for (i = 0; i < r->overlay_mod_count; ++i) {
                        if (r->overlay_mods[i].is_nv_umd && sa >= r->overlay_mods[i].base && sa < r->overlay_mods[i].base + r->overlay_mods[i].size) {
                            is_nv = TRUE;
                            break;
                        }
                    }
                }
                if (is_nv) {
                    uint32_t reserve_32 = 65536u; /* nvd3dum worker default 64 KiB 32-bit stack reserve */
                    struct { LONG ExitStatus; uint32_t TebBaseAddress; uint32_t ClientId[2]; uint32_t AffinityMask; LONG Priority; LONG BasePriority; } tbi;
                    ZeroMemory(&tbi, sizeof tbi);
                    if (qit && qit(th, 0 /* ThreadBasicInformation */, &tbi, sizeof tbi, NULL) == 0 && tbi.TebBaseAddress) {
                        uint32_t stack_base = 0, dealloc_stack = 0;
                        if (remote_read(r->proc, tbi.TebBaseAddress + 4u, &stack_base, 4) &&
                            remote_read(r->proc, tbi.TebBaseAddress + 0xE0Cu, &dealloc_stack, 4) &&
                            stack_base > dealloc_stack && (stack_base - dealloc_stack) <= 16u * 1024u * 1024u)
                            reserve_32 = stack_base - dealloc_stack;
                    }
                    ++nv_threads;
                    /* Every WOW64 thread also reserves a 256 KiB (262,144 B) 64-bit transition stack inside <4 GiB VA. */
                    nv_stack_bytes += reserve_32 + 262144u;
                }
                CloseHandle(th);
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    r->overlay_words[KNTWR_OVL_NV_DRIVER_THREADS] = nv_threads;
    r->overlay_words[KNTWR_OVL_NV_DRIVER_STACK_BYTES] = nv_stack_bytes;
}

static void print_overlay_report(const Run *r);
static void capture_overlay_report(Run *r, BOOL print)
{
    DWORD err = 0;
    if (!overlay_requested(r)) return;
    memset(r->overlay_words, 0, sizeof r->overlay_words);
    r->overlay_mod_count = 0;
    r->overlay_words[KNTWR_OVL_VERSION] = 1u;
    module_walk(r->pid, overlay_mod_cb, r, &err);
    scan_overlay_threads(r);
    r->overlay_words[KNTWR_OVL_TOTAL_FOREIGN_IMAGE_STACK_BYTES] =
        r->overlay_words[KNTWR_OVL_FOREIGN_HOOK_IMAGE_BYTES] +
        r->overlay_words[KNTWR_OVL_NV_UMD_IMAGE_BYTES] +
        r->overlay_words[KNTWR_OVL_NV_DRIVER_STACK_BYTES];
    r->have_overlay = TRUE;
    memcpy(r->last.overlay_words, r->overlay_words, sizeof r->overlay_words);
    if (print) print_overlay_report(r);
}

static const wchar_t *read_remote_ident(HANDLE p, uint32_t base, BOOL want_dll, RemoteIdent *out)
{
    uint8_t hdr[4096];
    const IMAGE_NT_HEADERS32 *nt;
    const wchar_t *why;
    if (!remote_read(p, base, hdr, sizeof hdr)) return L"remote PE header is unreadable";
    why = check_pe32_header(hdr, sizeof hdr, want_dll, &nt);
    if (why) return why;
    out->ts = nt->FileHeader.TimeDateStamp;
    out->size_of_image = nt->OptionalHeader.SizeOfImage;
    out->checksum = nt->OptionalHeader.CheckSum;
    out->characteristics = nt->FileHeader.Characteristics;
    if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
        out->dir_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        out->dir_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    } else {
        out->dir_rva = out->dir_size = 0;
    }
    return NULL;
}

typedef struct BufCtx {
    const uint8_t *b;
    uint32_t base_rva, size;
} BufCtx;

static const uint8_t *buf_rva(void *c, uint32_t rva, uint32_t len)
{
    const BufCtx *x = (const BufCtx *)c;
    if (rva >= x->base_rva && (uint64_t)rva + len <= (uint64_t)x->base_rva + x->size) return x->b + (rva - x->base_rva);
    return NULL;
}

/* Verifies the module the game actually loaded against the validated local DLL file. */
static const wchar_t *verify_remote_runtime(Run *r, uint32_t base)
{
    RemoteIdent id;
    const wchar_t *why;
    uint8_t *dir;
    BufCtx bc;
    uint32_t rvas[_countof(k_export_names)];
    why = read_remote_ident(r->proc, base, TRUE, &id);
    if (why) return why;
    if (id.ts != r->dll.ts || id.size_of_image != r->dll.size_of_image || id.checksum != r->dll.checksum)
        return L"loaded module headers (timestamp/size/checksum) differ from the validated DLL file";
    if (id.dir_rva != r->dll.dir_rva || id.dir_size != r->dll.dir_size) return L"loaded module export directory differs from the validated DLL file";
    if (id.dir_size > 1024 * 1024) return L"loaded module export directory is implausibly large";
    dir = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, id.dir_size);
    if (!dir) return L"out of memory reading the remote export directory";
    if (!remote_read(r->proc, base + id.dir_rva, dir, id.dir_size)) {
        HeapFree(GetProcessHeap(), 0, dir);
        return L"remote export directory is unreadable";
    }
    bc.b = dir;
    bc.base_rva = id.dir_rva;
    bc.size = id.dir_size;
    why = find_exports(buf_rva, &bc, id.dir_rva, id.dir_size, k_export_names, _countof(k_export_names), rvas);
    HeapFree(GetProcessHeap(), 0, dir);
    if (why) return why;
    if (rvas[0] != r->dll.start_rva || rvas[1] != r->dll.stop_rva || rvas[2] != r->dll.state_rva ||
        rvas[3] != r->dll.profile_rva || rvas[4] != r->dll.trace_rva || rvas[5] != r->dll.variant_bootstrap_rva)
        return L"loaded module export RVAs differ from the validated DLL file";
    return NULL;
}

/* The returned module handle is not identity: match the loaded file and validated image before calling any export. */
static BOOL accept_loaded_runtime(Run *r, uint32_t base, const wchar_t *loader)
{
    NameFind nf;
    FileId mod_id, dll_id;
    const wchar_t *why;
    DWORD err = 0;
    int rc;

    nf.name = RUNTIME_DLL_NAME;
    nf.base = nf.size = 0;
    rc = module_walk(r->pid, name_cb, &nf, &err);
    if (rc <= 0 || nf.base != base || !file_id_path(nf.path, &mod_id) || !file_id_handle(r->dll_file, &dll_id) ||
        !same_id(&mod_id, &dll_id)) {
        errsay(L"the module loaded by %ls (0x%08lX) is not the validated runtime DLL; the runtime was NOT started.\n",
               loader, (unsigned long)base);
        return FALSE;
    }
    why = verify_remote_runtime(r, base);
    if (why) {
        errsay(L"loaded runtime rejected: %ls. The runtime was NOT started.\n", why);
        return FALSE;
    }
    r->dll_base = base;
    r->state_addr = base + r->dll.state_rva;
    say(L"Runtime loaded at 0x%08lX and verified against the local file.\n", (unsigned long)base);
    return TRUE;
}

/* Locate kernel32!LoadLibraryW (possibly forwarded) in the game: containing local system module offset + matching remote module. */
static BOOL resolve_remote_loadlibrary(Run *r, uint32_t *addr)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll"), owner = NULL;
    FARPROC p = k32 ? GetProcAddress(k32, "LoadLibraryW") : NULL;
    wchar_t lpath[MAXP], *leaf;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS32 *nt;
    NameFind nf;
    RemoteIdent id;
    const wchar_t *why;
    DWORD err = 0;
    int rc;
    uint32_t off;

    if (!p) { win_fail(L"resolving local LoadLibraryW", GetLastError()); return FALSE; }
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)p, &owner)) {
        win_fail(L"finding the module containing LoadLibraryW", GetLastError());
        return FALSE;
    }
    if (GetModuleFileNameW(owner, lpath, MAXP) == 0) { win_fail(L"naming the module containing LoadLibraryW", GetLastError()); return FALSE; }
    leaf = wcsrchr(lpath, L'\\');
    leaf = leaf ? leaf + 1 : lpath;
    dos = (const IMAGE_DOS_HEADER *)owner;
    nt = (const IMAGE_NT_HEADERS32 *)((const uint8_t *)owner + dos->e_lfanew);
    nf.name = leaf;
    nf.base = nf.size = 0;
    rc = module_walk(r->pid, name_cb, &nf, &err);
    if (rc < 0) { win_fail(L"enumerating game modules", err); return FALSE; }
    if (rc == 0) { errsay(L"the game process has no module named %ls to host LoadLibraryW.\n", leaf); return FALSE; }
    why = read_remote_ident(r->proc, nf.base, TRUE, &id);
    if (why) { errsay(L"game module %ls rejected: %ls.\n", leaf, why); return FALSE; }
    if (id.ts != nt->FileHeader.TimeDateStamp || id.size_of_image != nt->OptionalHeader.SizeOfImage ||
        id.checksum != nt->OptionalHeader.CheckSum) {
        errsay(L"game module %ls does not match the local system module; refusing to call into it.\n", leaf);
        return FALSE;
    }
    off = (uint32_t)((uintptr_t)p - (uintptr_t)owner);
    if (off >= id.size_of_image) { errsay(L"LoadLibraryW offset is outside %ls.\n", leaf); return FALSE; }
    *addr = nf.base + off;
    return TRUE;
}

enum { RC_OK = 0, RC_TIMEOUT, RC_DIED, RC_CREATE };

/* A dying process terminates every one of its threads, a remote call's thread included, with the process exit status as
   the thread exit code.  That status is not the function's return value, so remote_call classifies a finished thread against
   the process before it hands the exit code to its caller.  The wait ceiling matches the other post-termination waits. */
enum { kDeathSettleMs = 5000 };

static const wchar_t *exit_status_name(DWORD s)
{
    switch (s) {
    case 0xC0000005u: return L" STATUS_ACCESS_VIOLATION";
    case 0xC000001Du: return L" STATUS_ILLEGAL_INSTRUCTION";
    case 0xC0000094u: return L" STATUS_INTEGER_DIVIDE_BY_ZERO";
    case 0xC00000FDu: return L" STATUS_STACK_OVERFLOW";
    case 0xC0000135u: return L" STATUS_DLL_NOT_FOUND";
    case 0xC0000142u: return L" STATUS_DLL_INIT_FAILED";
    case 0xC00001A5u: return L" STATUS_INVALID_EXCEPTION_HANDLER";
    case 0xC0000374u: return L" STATUS_HEAP_CORRUPTION";
    case 0xC0000409u: return L" STATUS_STACK_BUFFER_OVERRUN";
    case 0x80000003u: return L" STATUS_BREAKPOINT";
    default: return L"";
    }
}

/* TRUE once the game process has terminated (object signalled, or its exit status already published). */
static BOOL game_terminated(Run *r)
{
    DWORD status;
    if (WaitForSingleObject(r->proc, 0) == WAIT_OBJECT_0) return TRUE;
    return GetExitCodeProcess(r->proc, &status) && status != STILL_ACTIVE;
}

/* Records an observed game exit (receipt game_exited / game_exit_code and the failure summary) without touching a live game. */
static void note_game_exit(Run *r)
{
    DWORD status;
    if (r->game_exited || !r->proc) return;
    if (!GetExitCodeProcess(r->proc, &status)) return;
    if (status == STILL_ACTIVE && WaitForSingleObject(r->proc, 0) != WAIT_OBJECT_0) return;
    r->game_exited = TRUE;
    r->game_exit = status;
}

/* The game died while a remote call was in flight: record its exit status and report that as the cause. */
static void report_remote_death(Run *r, const wchar_t *what)
{
    note_game_exit(r);
    if (r->game_exited)
        errsay(L"%ls: the game process exited while the remote call was running (exit status 0x%08lX%ls).\n", what,
               (unsigned long)r->game_exit, exit_status_name(r->game_exit));
    else
        errsay(L"%ls: the game process exited while the remote call was running.\n", what);
}

/* impossible_bits: exit-code bits a genuine return value never has (an HMODULE is 64 KiB aligned; the kntwr entry points
   return small codes).  A code with one of them set is a process exit status; the process object is then awaited, which
   settles the thread-versus-process signalling order without delaying any real result. */
static int remote_call(Run *r, uint32_t fn, uint32_t arg, DWORD timeout_ms, DWORD impossible_bits, DWORD *exit_code, DWORD *err)
{
    HANDLE th, w[2];
    DWORD tid, wr;
    int rc;
    th = CreateRemoteThread(r->proc, NULL, 0, (LPTHREAD_START_ROUTINE)(uintptr_t)fn, (LPVOID)(uintptr_t)arg, 0, &tid);
    if (!th) { *err = GetLastError(); return RC_CREATE; }
    w[0] = th;
    w[1] = r->proc;
    wr = WaitForMultipleObjects(2, w, FALSE, timeout_ms);
    if (wr == WAIT_OBJECT_0 || (wr == WAIT_OBJECT_0 + 1 && WaitForSingleObject(th, 0) == WAIT_OBJECT_0)) {
        if (!GetExitCodeThread(th, exit_code)) { *err = GetLastError(); rc = RC_CREATE; }
        else if (game_terminated(r) ||
                 ((*exit_code & impossible_bits) && WaitForSingleObject(r->proc, kDeathSettleMs) == WAIT_OBJECT_0)) rc = RC_DIED;
        else rc = RC_OK;
    } else if (wr == WAIT_OBJECT_0 + 1) {
        rc = RC_DIED;
    } else {
        rc = RC_TIMEOUT;   /* thread may still be running in the game: caller must not free what it uses */
    }
    CloseHandle(th);
    return rc;
}

/* ------------------------------------------------------------------------------------------------ status */
static BOOL read_status(Run *r, kntwr_status *out, const wchar_t **why)
{
    int i;
    for (i = 0; i < 16; ++i) {
        uint32_t s1, s2;
        if (!remote_read(r->proc, r->state_addr, &s1, 4)) { *why = L"ReadProcessMemory on kntwr_state failed"; return FALSE; }
        if (s1 & 1) { Sleep(0); continue; }
        if (!remote_read(r->proc, r->state_addr, out, sizeof *out)) { *why = L"ReadProcessMemory on kntwr_state failed"; return FALSE; }
        if (!remote_read(r->proc, r->state_addr, &s2, 4)) { *why = L"ReadProcessMemory on kntwr_state failed"; return FALSE; }
        if (s1 != s2 || out->sequence != s1) continue;
        if (out->abi != KNTWR_ABI || out->size != sizeof *out) {
            *why = L"kntwr_state ABI/size does not match this launcher";
            return FALSE;
        }
        return TRUE;
    }
    *why = L"no coherent kntwr_state snapshot (sequence kept changing)";
    return FALSE;
}

static void print_status(const kntwr_status *s, uint32_t req)
{
    wchar_t a[192], m[192];
    mask_str(s->active_mask, a, 192);
    mask_str(req & ~s->active_mask, m, 192);
    say(L"  phase=%ls active=[%ls] missing=[%ls] generation=%lu tick=%lu workers=%lu error=0x%08lX detail=0x%08lX probe=0x%03lX\n",
        phase_name(s->phase), a, m, (unsigned long)s->generation, (unsigned long)s->tick, (unsigned long)s->workers,
        (unsigned long)s->error, (unsigned long)s->error_detail, (unsigned long)s->probe);
}

static void print_counters(const kntwr_status *s)
{
    say(L"  counters: collision_cache_hits=%lu worker_chunks=%lu storage=%lu retained=%lu bytes\n",
        (unsigned long)s->collision_cache_hits, (unsigned long)s->worker_chunks,
        (unsigned long)s->storage_bytes, (unsigned long)s->retained_bytes);
}
/* In-process crash capture (kntwr_status::crash_words, layout in kntwr_runtime.h). Prints nothing when no exception was recorded. */
static void print_crash(const kntwr_status *s)
{
    static const wchar_t *const modules[4] = {L"main image", L"runtime dll", L"private clone", L"other"};
    static const wchar_t *const accesses[4] = {L"read", L"write", L"execute", L"n/a"};
    static const wchar_t *const dump_states[4] = {L"none", L"in progress", L"written", L"failed"};
    const uint32_t *c = s->crash_words;
    const uint32_t st = c[7];
    const unsigned dumps = (st >> 14) & 3u, dump_state = (st >> 12) & 3u;
    unsigned i;
    if (!c[0]) return;
    say(L"crash: n=%lu code=0x%08lX thread=%lu%ls eip=0x%08lX (%ls; raw 0x%08lX) %ls address=0x%08lX tick=%lu "
        L"worker[running=%u busy=%u swapped=%u parked=%u in_think=%u] repeat=%u dump=%ls dumps=%u err=0x%04lX",
        (unsigned long)c[0], (unsigned long)c[2], (unsigned long)c[1],
        (st & 0x200u) ? L" (tick thread)" : (st & 0x400u) ? L" (ai worker)" : L"",
        (unsigned long)c[3], modules[st & 3u], (unsigned long)c[4], accesses[(st >> 2) & 3u], (unsigned long)c[5],
        (unsigned long)c[6], (st >> 4) & 1u, (st >> 5) & 1u, (st >> 6) & 1u, (st >> 7) & 1u, (st >> 8) & 1u,
        (st >> 11) & 1u, dump_states[dump_state], dumps, (unsigned long)(st >> 16));
    if (dump_state == 2u && dumps)
        say(L" file=F:\\NTW2\\translated_code\\analysis\\crashdumps\\kntwr-%lu-%u.dmp", (unsigned long)s->pid, dumps - 1u);
    say(L" stack=[");
    for (i = 8; i < 24 && c[i]; ++i) say(L"%ls%08lX", i > 8 ? L" " : L"", (unsigned long)c[i]);
    say(L"]\n");
    say(L"  crash regs: esp=%08lX ebp=%08lX eax=%08lX ecx=%08lX edx=%08lX esi=%08lX edi=%08lX\n",
        (unsigned long)c[24], (unsigned long)c[25], (unsigned long)c[26], (unsigned long)c[27], (unsigned long)c[28],
        (unsigned long)c[29], (unsigned long)c[30]);
}

/* --va-watch (kntwr_status::va_watch_words, layout enum kntwr_va_word). One line of the current sample; `ring` adds the last
   KNTWR_VA_RING_ENTRIES seconds oldest-first (the curve before a crash). Prints nothing when the sampler never ran. */
static void print_va_watch(const kntwr_status *s, BOOL ring)
{
    static const wchar_t *const phases[9] = {L"idle", L"verifying", L"waiting", L"activating", L"active", L"restoring", L"failed", L"stopped", L"?"};
    const uint32_t *v = s->va_watch_words;
    unsigned i;
    if (!v[KNTWR_VA_SAMPLES]) return;
    say(L"va: avail=%lu MiB (min %lu MiB at %lu s, %ls) largest_free=%lu MiB (min %lu) free_regions=%lu reserved=%lu MiB "
        L"committed=%lu MiB image=%lu MiB mapped=%lu MiB samples=%lu\n",
        (unsigned long)(((uint64_t)v[KNTWR_VA_AVAIL_HI] << 32 | v[KNTWR_VA_AVAIL_LO]) >> 20),
        (unsigned long)(((uint64_t)v[KNTWR_VA_MIN_AVAIL_HI] << 32 | v[KNTWR_VA_MIN_AVAIL_LO]) >> 20),
        (unsigned long)v[KNTWR_VA_MIN_UPTIME_S], phases[v[KNTWR_VA_MIN_PHASE] < 8u ? v[KNTWR_VA_MIN_PHASE] : 8u],
        (unsigned long)v[KNTWR_VA_LARGEST_FREE], (unsigned long)v[KNTWR_VA_MIN_LARGEST_FREE], (unsigned long)v[KNTWR_VA_FREE_REGIONS],
        (unsigned long)v[KNTWR_VA_RESERVED_MIB], (unsigned long)v[KNTWR_VA_COMMITTED_MIB], (unsigned long)v[KNTWR_VA_IMAGE_MIB],
        (unsigned long)v[KNTWR_VA_MAPPED_MIB], (unsigned long)v[KNTWR_VA_SAMPLES]);
    if (!ring) return;
    say(L"  va ring (uptime s: avail MiB / largest free MiB / phase), oldest first:");
    for (i = 0; i < KNTWR_VA_RING_ENTRIES; ++i) {
        const unsigned slot = (v[KNTWR_VA_RING_NEXT] + i) % KNTWR_VA_RING_ENTRIES;
        const uint32_t *e = v + KNTWR_VA_RING_BASE + slot * KNTWR_VA_RING_WORDS;
        if (i < KNTWR_VA_RING_ENTRIES - (v[KNTWR_VA_RING_NEXT] < KNTWR_VA_RING_ENTRIES ? v[KNTWR_VA_RING_NEXT] : KNTWR_VA_RING_ENTRIES)) continue;
        say(L" %lu:%lu/%lu/%ls", (unsigned long)e[0], (unsigned long)e[1], (unsigned long)e[2], phases[e[3] < 8u ? e[3] : 8u]);
    }
    say(L"\n");
}
/* Live crash hand-off: the faulting thread publishes the record and waits (bounded) for this acknowledgement before it lets the
   game's own handler terminate the process; the 200 ms status poll is the only chance to see the record in a dying process. */
static void observe_crash(Run *r, const kntwr_status *s)
{
    uint32_t tag, ack;
    SIZE_T wrote = 0;
    if (!s->crash_words[0]) return;
    tag = (s->crash_words[0] & 0xFFFFu) | (((s->crash_words[7] >> 12) & 3u) << 16) | 0x80000000u;
    if (tag == r->crash_tag) return;
    r->crash_tag = tag;
    if (!(s->crash_words[7] & 0x800u)) print_crash(s);   /* a repeat of an earlier signature is not printed until the final recap */
    ack = tag;
    WriteProcessMemory(r->proc, (LPVOID)(uintptr_t)(r->state_addr + (uint32_t)offsetof(kntwr_status, crash_words) + 31u * 4u),
                       &ack, sizeof ack, &wrote);
}
static const char *const k_ai_completion_metrics[KNTWR_AI_COMPLETION_WORDS] = { KNTWR_AI_COMPLETION_LABELS };
static const char *const k_ai_ctrl_reuse_metrics[KNTWR_AI_CTRL_REUSE_WORDS] = { KNTWR_AI_CTRL_REUSE_LABELS };
static const char *const k_ai_ctrl_geometry_metrics[KNTWR_AI_CTRL_GEOMETRY_WORDS] = { KNTWR_AI_CTRL_GEOMETRY_LABELS };
static const char *const k_brain_target_cull_metrics[4] = { KNTWR_AI_TARGET_CULL_LABELS };
static const char *const k_ai_poly_metrics[KNTWR_AI_POLY_WORDS] = { KNTWR_AI_POLY_LABELS };
static const char *const k_ai_record_test_metrics[KNTWR_AI_RECORD_TEST_WORDS] = { KNTWR_AI_RECORD_TEST_LABELS };
static const char *const k_arena_metrics[KNTWR_ARENA_WORDS] = { KNTWR_ARENA_LABELS };
static const char *const k_overlay_metrics[KNTWR_OVERLAY_WORDS] = { KNTWR_OVERLAY_LABELS };
static const char *const k_mounted_officer_metrics[KNTWR_MOUNTED_OFFICER_WORDS] = { KNTWR_MOUNTED_OFFICER_LABELS };
static BOOL ai_ctrl_geometry_measured(const kntwr_status *s, uint32_t flags)
{
    return (s->ai_ctrl_reuse_words[15] & flags & KNTWR_AI_CTRL_GEOMETRY) != 0;
}
static void print_ai_ctrl(const kntwr_status *s, uint32_t ai_ctrl_flags)
{
    const uint32_t *w = s->ai_ctrl_reuse_words;
    unsigned i;
    if (!(w[15] & KNTWR_AI_CTRL_HISTOGRAM)) return;
    say(L"  ai_ctrl: flags=0x%lX latched=0x%lX", (unsigned long)(w[15] & 0xFFu), (unsigned long)(w[15] >> 8));
    for (i = 0; i < 15; ++i) say(L" %hs=%lu", k_ai_ctrl_reuse_metrics[i], (unsigned long)w[i]);
    say(L"\n  ai_ctrl_geometry:");
    if (ai_ctrl_geometry_measured(s, ai_ctrl_flags)) {
        for (i = 0; i < KNTWR_AI_CTRL_GEOMETRY_WORDS; ++i)
            say(L" %hs=%lu", k_ai_ctrl_geometry_metrics[i], (unsigned long)s->ai_ctrl_geometry_words[i]);
    } else say(L" null");
    say(L"\n");
}
static double pct(uint32_t part, uint32_t whole) { return whole ? 100.0 * (double)part / (double)whole : 0.0; }
static void print_ai_poly(const uint32_t *w, uint32_t thinks, BOOL attribution)
{
    unsigned i;
    if (!w[0]) return;
    say(L"  ai_poly: mode=live calls=%lu served=%.1f%% fallback kind=%lu fp_state=%lu domain=%lu walk_cap=%lu busy=%lu",
        (unsigned long)w[2], pct(w[3], w[2]), (unsigned long)w[4], (unsigned long)w[5], (unsigned long)w[6],
        (unsigned long)w[7], (unsigned long)w[25]);
    if (!attribution) { say(L"\n"); return; }
    say(L" mean_vertices=%.1f max_vertices=%lu", w[3] ? (double)w[13] / w[3] : 0.0, (unsigned long)w[14]);
    /* Within-run gain estimate (rdtsc kilocycles): native cost of the served calls = served_fast * sampled_native / sampled_fast. */
    if (w[26] && w[28] && w[29] && w[31]) {
        const double est_native = (double)w[26] * (double)w[27] / (double)w[28];
        const double saved_ms = (est_native - (double)w[26]) * 1024.0 / ((double)w[31] * 1000.0);
        say(L"\n  ai_poly gain: sampled=%lu S=%.2f served_fast=%.1f ms est_native_served=%.1f ms fallback_native=%.1f ms served_time_share=%.1f%% est_saved=%.1f ms",
            (unsigned long)w[29], (double)w[27] / (double)w[28], (double)w[26] * 1024.0 / ((double)w[31] * 1000.0),
            est_native * 1024.0 / ((double)w[31] * 1000.0), (double)w[30] * 1024.0 / ((double)w[31] * 1000.0),
            100.0 * est_native / (est_native + (double)w[30]), saved_ms);
        if (thinks) say(L" per_think=%.2f ms (thinks=%lu)", saved_ms / (double)thinks, (unsigned long)thinks);
    }
    say(L"\n  ai_poly words:");
    for (i = 0; i < KNTWR_AI_POLY_WORDS; ++i)
        if (w[i]) say(L" %hs=%lu", k_ai_poly_metrics[i], (unsigned long)w[i]);
    say(L"\n");
}
static void print_ai_record_test(const uint32_t *w, BOOL attribution)
{
    unsigned i;
    if (!w[0]) return;
    say(L"  ai_record_test: mode=live calls=%lu served=%.1f%% fallback kind=%lu fp_state=%lu domain=%lu walk_cap=%lu busy=%lu",
        (unsigned long)w[4], pct(w[5], w[4]), (unsigned long)w[6], (unsigned long)w[7],
        (unsigned long)w[8], (unsigned long)w[9], (unsigned long)w[10]);
    if (!attribution) { say(L"\n"); return; }
    say(L" slot_routed=%lu slot_unrouted=%lu mean_records=%.1f max_records=%lu",
        (unsigned long)w[2], (unsigned long)w[3], w[5] ? (double)w[16] / w[5] : 0.0, (unsigned long)w[17]);
    if (w[23]) {
        const double ms_per_kc = 1024.0 / ((double)w[23] * 1000.0);
        if (w[18] && w[20] && w[21]) {
            const double est_native = (double)w[18] * (double)w[19] / (double)w[20];
            say(L"\n  ai_record_test gain: sampled=%lu S=%.2f served_fast=%.1f ms est_native_served=%.1f ms fallback_native=%.1f ms est_saved=%.1f ms",
                (unsigned long)w[21], (double)w[19] / (double)w[20], (double)w[18] * ms_per_kc, est_native * ms_per_kc, (double)w[22] * ms_per_kc,
                (est_native - (double)w[18]) * ms_per_kc);
        }
        say(L"\n  ai_record_test route: entry_total=%.1f ms entry_max=%.3f ms served_fast_us=%.1f", (double)w[24] * ms_per_kc, (double)w[25] / 1000.0,
            (double)w[18] * ms_per_kc * 1000.0);
    }
    say(L"\n  ai_record_test words:");
    for (i = 0; i < KNTWR_AI_RECORD_TEST_WORDS; ++i)
        if (w[i]) say(L" %hs=%lu", k_ai_record_test_metrics[i], (unsigned long)w[i]);
    say(L"\n");
}
static void print_ai_claim_once(const uint32_t *w)
{
    if (!w[24]) return;
    say(L"  ai_claim_once: calls=%lu entries=%lu (%.2f/call, max %lu) masked_recomputes=%lu calls_masked=%lu refused_state=%lu refused_other=%lu"
        L" no_final_tail=%lu hashed_calls=%lu hash=0x%08lX\n",
        (unsigned long)w[24], (unsigned long)w[25], (double)w[25] / w[24], (unsigned long)(w[30] & 0xFFu), (unsigned long)w[26], (unsigned long)w[27],
        (unsigned long)w[28], (unsigned long)w[29], (unsigned long)((w[30] >> 8) & 0xFFu), (unsigned long)(w[30] >> 16), (unsigned long)w[31]);
}
static void print_brain_target_cull(const uint32_t *w)
{
    if (!w[16]) return;
    say(L"  brain_target_cull: loops=%lu candidates=%lu (%.1f/loop) predicates=%lu culled=%lu (%.2f%% of candidates; flag searches %lu)\n",
        (unsigned long)w[16], (unsigned long)w[17], w[16] ? (double)w[17] / w[16] : 0.0, (unsigned long)w[18],
        (unsigned long)(w[17] > w[18] ? w[17] - w[18] : 0u), pct(w[17] > w[18] ? w[17] - w[18] : 0u, w[17]), (unsigned long)(w[19] >> 24));
}
static uint64_t status_u64(const uint32_t *p) { return ((uint64_t)p[1] << 32) | p[0]; }

static uint64_t tail_us(const uint32_t *p, uint64_t frequency)
{
    uint64_t ticks = status_u64(p);
    return ticks / frequency * 1000000 + ticks % frequency * 1000000 / frequency;
}
#define SOLVER_TICK_TABLE 60u
#define SOLVER_SOLVE_TABLE 268u
#define SOLVER_ENTRY_WORDS 13u
#define SOLVER_SOLVE_WORDS 16u
static void print_army_solver(const uint32_t *w, BOOL attribution)
{
    unsigned i;
    if (!w[0]) return;
    say(L"army_solver v%lu: mode=%ls started=%lu ticks=%lu solves=%lu flag1=%lu kernel=%lu flag0_native=%lu foreign_native=%lu "
        L"fallback(too_large=%lu range=%lu list_state=%lu guard=%lu env=%lu)\n",
        (unsigned long)w[0], w[1] == 1u ? L"memo" : L"forward", (unsigned long)w[2], (unsigned long)w[3], (unsigned long)w[4],
        (unsigned long)w[5], (unsigned long)w[6], (unsigned long)w[7], (unsigned long)w[8], (unsigned long)w[9], (unsigned long)w[10],
        (unsigned long)w[11], (unsigned long)w[12], (unsigned long)w[13]);
    if (!attribution) return;
    say(L"  route: assign_calls=%lu r1=%lu r1b=%lu r2=%lu shim_suppressed=%lu shim_forwarded=%lu | native_us=%lu kernel_us=%lu observer_us=%lu | "
        L"evals=%I64u distinct=%I64u iterations=%I64u swaps=%lu removals=%lu | max_m=%lu max_formation=%lu members_sum=%lu | "
        L"m hist 1-16=%lu 17-64=%lu 65-128=%lu 129-256=%lu 257-512=%lu >512=%lu\n",
        (unsigned long)w[20], (unsigned long)w[21], (unsigned long)w[22], (unsigned long)w[23], (unsigned long)w[18], (unsigned long)w[19],
        (unsigned long)w[24], (unsigned long)w[25], (unsigned long)w[42],
        ((unsigned __int64)w[27] << 32) | w[26], ((unsigned __int64)w[29] << 32) | w[28], ((unsigned __int64)w[31] << 32) | w[30],
        (unsigned long)w[32], (unsigned long)w[33], (unsigned long)w[34], (unsigned long)w[35], (unsigned long)w[43],
        (unsigned long)w[36], (unsigned long)w[37], (unsigned long)w[38], (unsigned long)w[39], (unsigned long)w[40], (unsigned long)w[41]);
    say(L"  phases (timed kernel solves=%lu, kernel total %lu us): scans=%I64u cost_phase=%lu us (gather+table fill) loop_phase=%lu us | gather=%lu us | fallbacks fpenv=%lu ctx=%lu empty_native=%lu | solves via 18F12AA direct=%lu (via 53765A shim = solves - this)\n",
        (unsigned long)w[48], (unsigned long)w[49], ((unsigned __int64)w[45] << 32) | w[44], (unsigned long)w[46], (unsigned long)w[47], (unsigned long)w[50], (unsigned long)w[52], (unsigned long)w[53], (unsigned long)w[54], (unsigned long)w[51]);
    say(L"  cache route: assignments=%lu solved_kernel=%lu (solve flags bit9 marks cache origin)\n",
        (unsigned long)w[55], (unsigned long)w[56]);
    say(L"  command route (57B021 rewrite): assignments=%lu solved_kernel=%lu gate_native=%lu (solve flags bit10 marks command origin)\n",
        (unsigned long)w[57], (unsigned long)w[58], (unsigned long)w[59]);
    for (i = 0; i < 16; ++i) {
        const uint32_t *e = w + SOLVER_TICK_TABLE + i * SOLVER_ENTRY_WORDS;
        if (!e[0] && !e[1]) continue;
        say(L"  tick%lu: tick=%lu solves=%lu formations(distinct among flag=1 solves)=%lu native=%lu us kernel=%lu us evals=%lu distinct=%lu iterations=%lu max_m=%lu "
            L"solved_kernel=%lu fallbacks=%lu swaps=%lu assign_formations=%lu\n",
            (unsigned long)i, (unsigned long)e[0], (unsigned long)e[1], (unsigned long)e[2], (unsigned long)e[3], (unsigned long)e[4],
            (unsigned long)e[5], (unsigned long)e[6], (unsigned long)e[7], (unsigned long)e[8], (unsigned long)e[9], (unsigned long)e[10],
            (unsigned long)e[11], (unsigned long)e[12]);
    }
    for (i = 0; i < 16; ++i) {
        const uint32_t *e = w + SOLVER_SOLVE_TABLE + i * SOLVER_SOLVE_WORDS;
        if (!e[0] && !e[1] && !e[2]) continue;
        say(L"  solve%lu: tick=%lu F=0x%08lX m=%lu evals=%lu distinct=%lu iterations=%lu native=%lu us kernel=%lu us swaps=%lu flags=0x%lX "
            L"members=%lu eax=0x%08lX scans=%lu cost=%lu us loop=%lu us\n",
            (unsigned long)i, (unsigned long)e[0], (unsigned long)e[1], (unsigned long)e[2], (unsigned long)e[3], (unsigned long)e[4],
            (unsigned long)e[5], (unsigned long)e[6], (unsigned long)e[7], (unsigned long)e[8], (unsigned long)e[9], (unsigned long)e[10],
            (unsigned long)e[11], (unsigned long)e[12], (unsigned long)e[13], (unsigned long)e[14]);
    }
}
static void print_arena(const kntwr_status *s)
{
    const uint32_t *w = s->arena_words, *v = s->visual_words;
    unsigned i;
    say(L"arena: pose_group_peak=%lu request_bytes_peak=%lu jumbo_allocations=%lu\n",
        (unsigned long)v[KNTWR_POSE_GROUP_PEAK], (unsigned long)v[KNTWR_POSE_REQUEST_PEAK],
        (unsigned long)v[KNTWR_POSE_JUMBO_ALLOCS]);
    if (!w[0]) return;
    for (i = 0; i < KNTWR_ARENA_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_arena_metrics[i], (unsigned long)w[i], (i + 1) % 4 ? L" " : L"\n");
}
static void print_overlay_words_row(const uint32_t *w)
{
    unsigned i;
    if (!w[0]) return;
    say(L"overlay:\n");
    for (i = 0; i < KNTWR_OVERLAY_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_overlay_metrics[i], (unsigned long)w[i], (i + 1) % 4 ? L" " : L"\n");
}
static void print_overlay_report(const Run *r)
{
    const uint32_t *w = r->overlay_words;
    unsigned i;
    if (!r->have_overlay || !w[0]) return;
    say(L"Overlay / foreign & driver VA report (report-only; unloading an overlay DLL that has hooked Present is unsafe):\n");
    say(L"  modules=%lu foreign_hook=%lu (%.2f MiB) nv_umd=%lu (%.2f MiB) splits_low_hole=%lu nv_driver_threads=%lu (stack_va=%.2f MiB, incl. 256 KiB WOW64/thread) total_foreign_image_stack=%.2f MiB (%lu B)\n",
        (unsigned long)w[KNTWR_OVL_TOTAL_MODULES],
        (unsigned long)w[KNTWR_OVL_FOREIGN_HOOK_MODULES], (double)w[KNTWR_OVL_FOREIGN_HOOK_IMAGE_BYTES] / (1024.0 * 1024.0),
        (unsigned long)w[KNTWR_OVL_NV_UMD_MODULES], (double)w[KNTWR_OVL_NV_UMD_IMAGE_BYTES] / (1024.0 * 1024.0),
        (unsigned long)w[KNTWR_OVL_SPLITS_LOW_HOLE_COUNT],
        (unsigned long)w[KNTWR_OVL_NV_DRIVER_THREADS], (double)w[KNTWR_OVL_NV_DRIVER_STACK_BYTES] / (1024.0 * 1024.0),
        (double)w[KNTWR_OVL_TOTAL_FOREIGN_IMAGE_STACK_BYTES] / (1024.0 * 1024.0),
        (unsigned long)w[KNTWR_OVL_TOTAL_FOREIGN_IMAGE_STACK_BYTES]);
    for (i = 0; i < r->overlay_mod_count; ++i) {
        const struct OverlayMod *m = &r->overlay_mods[i];
        say(L"  [%ls] %ls base=0x%08lX..0x%08lX size=%lu KiB (%.2f MiB) splits_low_hole=%ls\n",
            m->is_nv_umd ? L"nv_umd" : L"foreign_hook", m->name,
            (unsigned long)m->base, (unsigned long)(m->base + m->size),
            (unsigned long)(m->size / 1024u), (double)m->size / (1024.0 * 1024.0),
            m->splits_low_hole ? L"YES" : L"no");
    }
}
static void print_overlay(const uint32_t *w)
{
    print_overlay_words_row(w);
}
static void print_mounted_officer(const uint32_t *w)
{
    unsigned i;
    if (!w[0]) return;
    say(L"  mounted_officer: units_seen=%lu eligible(no mounts)=%lu officer_first=%lu has_mounts=%lu skipped_no_refs=%lu skipped_no_officer=%lu MOUNTS_CREATED=%lu "
        L"attach_failures=%lu alloc_failures=%lu faults=%lu patch_installed=%lu visual_gate=%lu\n",
        (unsigned long)w[2], (unsigned long)w[3], (unsigned long)w[4], (unsigned long)w[5], (unsigned long)w[6], (unsigned long)w[7], (unsigned long)w[8],
        (unsigned long)w[9], (unsigned long)w[10], (unsigned long)w[14], (unsigned long)w[15], (unsigned long)(w[1] >> 3 & 1u));
    say(L"  mounted_officer words:");
    for (i = 0; i < KNTWR_MOUNTED_OFFICER_WORDS; ++i) say(L" %hs=%lu", k_mounted_officer_metrics[i], (unsigned long)w[i]);
    say(L"\n");
}
/* Clip picker crash guard (src/animation/kntwr_clip_picker_guard.h): always installed; printed only when the guard saw a cold request. */
static void print_anim_guard(const uint32_t *w)
{
    static const char *const names[KNTWR_ANIM_GUARD_WORDS] = { KNTWR_ANIM_GUARD_LABELS };
    unsigned i;
    if (!w[7] || !w[0]) return;
    say(L"  anim_guard:");
    for (i = 0; i < KNTWR_ANIM_GUARD_WORDS; ++i) say(L" %hs=%lu", names[i], (unsigned long)w[i]);
    say(L"\n");
}
/* drag-ladder (src/formation/kntwr_drag_ladder_hook.h): printed only when the runtime published the row (word 0 = version). */
static void print_drag_ladder(const uint32_t *w)
{
    static const char *const names[KNTWR_DRAG_LADDER_WORDS] = { KNTWR_DRAG_LADDER_LABELS };
    unsigned i;
    if (!w[0]) return;
    say(L"  drag_ladder: files-per-row laddered at source (FilesPerRow 0x642C90) applied_this_run=%ls calls=%lu laddered=%lu passthrough=%lu faults=%lu last_files=%lu->%lu\n",
        w[2] ? L"APPLIED" : L"NOT-APPLIED", (unsigned long)w[3], (unsigned long)w[4], (unsigned long)w[5], (unsigned long)w[6],
        (unsigned long)w[7], (unsigned long)w[8]);
    say(L"  drag_ladder words:");
    for (i = 0; i < KNTWR_DRAG_LADDER_WORDS; ++i) say(L" %hs=%lu", names[i], (unsigned long)w[i]);
    say(L"\n");
}
/* wounded (src/animation/kntwr_wounded_hook.h): printed only when the runtime published the row (word 0 = version). */
static void print_wounded(const uint32_t *w)
{
    static const char *const names[KNTWR_WOUNDED_WORDS] = { KNTWR_WOUNDED_LABELS };
    unsigned i;
    if (!w[0]) return;
    say(L"  wounded: state-commit detour (0x653F1A) applied_this_run=%ls calls=%lu flipped=%lu eligible=%lu denied_roll=%lu untagged=%lu faults=%lu\n",
        w[2] ? L"APPLIED" : L"NOT-APPLIED", (unsigned long)w[3], (unsigned long)w[7], (unsigned long)w[6],
        (unsigned long)w[8], (unsigned long)w[9], (unsigned long)w[11]);
    say(L"  wounded words:");
    for (i = 0; i < KNTWR_WOUNDED_WORDS; ++i) say(L" %hs=%lu", names[i], (unsigned long)w[i]);
    say(L"\n");
}
static void print_module_words(const Run *r)
{
    const kntwr_status *s = &r->last;
    const BOOL attribution = attribution_enabled(r);
    const struct { const wchar_t *name; const uint32_t *words; unsigned count; } rows[] = {
        { L"tick_cadence", s->tick_words, _countof(s->tick_words) },
        { L"sim_tick", s->sim_words, _countof(s->sim_words) },
        { L"ai_planner", s->planner_words, _countof(s->planner_words) },
        { L"planner_walk", s->planner_walk_words, _countof(s->planner_walk_words) },
        { L"ai_async", s->ai_words, _countof(s->ai_words) },
        { L"ai_async_extra", s->ai_extra_words, _countof(s->ai_extra_words) },
        { L"crash", s->crash_words, _countof(s->crash_words) },
        { L"ai_slices", s->ai_slice_words, _countof(s->ai_slice_words) },
        { L"visual", s->visual_words, _countof(s->visual_words) },
        { L"ai_slice_sites", s->ai_slice_site_words, _countof(s->ai_slice_site_words) },
        { L"collision", s->collision_words, _countof(s->collision_words) },
        { L"collide", s->collide_words, _countof(s->collide_words) },
        { L"loco", s->loco_words, _countof(s->loco_words) },
        { L"loco_grid", s->loco_grid_words, _countof(s->loco_grid_words) },
        { L"loco_parallel", s->loco_parallel_words, _countof(s->loco_parallel_words) },
        { L"loco_owned", s->loco_owned_words, _countof(s->loco_owned_words) },
        { L"loco_owned_detail", s->loco_owned_detail_words, _countof(s->loco_owned_detail_words) },
        { L"loco_owned_phase", s->loco_owned_phase_words, _countof(s->loco_owned_phase_words) },
        { L"loco_owned_load", s->loco_owned_load_words, _countof(s->loco_owned_load_words) },
        { L"loco_grid_v2", s->loco_grid_v2_words, _countof(s->loco_grid_v2_words) },
        { L"collide_source", s->collide_source_words, _countof(s->collide_source_words) },
        { L"memory", s->memory_words, _countof(s->memory_words) },
        { L"collide_contact", s->collide_contact_words, _countof(s->collide_contact_words) },
        { L"loco_cw", s->loco_cw_words, _countof(s->loco_cw_words) },
        { L"loco_grid_build", s->loco_grid_build_words, _countof(s->loco_grid_build_words) },
    };
    unsigned i, j;
    for (i = 0; i < _countof(rows); ++i) {
        if (!attribution && (rows[i].words == s->tick_words || rows[i].words == s->sim_words)) continue;
        say(L"  %ls words:", rows[i].name);
        for (j = 0; j < rows[i].count; ++j) say(L" %lu", (unsigned long)rows[i].words[j]);
        say(L"\n");
    }
    if (attribution) {
        const uint32_t *q = s->planner_walk_words;
        say(L"  planner walks (7C7DC0 route only; think = site-34 scope): scopes=%lu walks/think=%.3f "
            L"nodes/walk=%.3f interests/walk=%.3f filters/walk=%.3f gather/walk-time=%.3f%% "
            L"polygon/walk-time=%.3f%% memo hits=%lu misses=%lu unsupported=%lu\n",
            (unsigned long)q[0], q[0] ? (double)q[1]/q[0] : 0.0,
            q[1] ? (double)q[3]/q[1] : 0.0, q[1] ? (double)q[5]/q[1] : 0.0,
            q[1] ? (double)q[6]/q[1] : 0.0, q[7] ? 100.0*q[8]/q[7] : 0.0,
            q[7] ? 100.0*q[9]/q[7] : 0.0,
            (unsigned long)q[12], (unsigned long)q[13], (unsigned long)q[14]);
    }
    if (attribution) {
        const uint32_t *a=s->ai_completion_words;
        say(L"  ai_async: same-tick completion; dispatched=%lu completed=%lu max_planner_us=%lu "
            L"barriers=%lu max_barrier_us=%lu event_errors=%lu worker_tid=%lu\n",
            (unsigned long)s->ai_words[0], (unsigned long)a[0], (unsigned long)a[2],
            (unsigned long)a[3], (unsigned long)a[5], (unsigned long)s->ai_words[10],
            (unsigned long)s->ai_slice_words[7]);
        for (i=0;i<KNTWR_AI_COMPLETION_WORDS;++i)
            say(L"  %hs=%lu%ls",k_ai_completion_metrics[i],(unsigned long)a[i],(i+1)%3 ? L" " : L"\n");
    }
    else say(L"  ai_async: dispatched=%lu completed=%lu event_errors=%lu\n",
             (unsigned long)s->ai_words[0], (unsigned long)s->ai_completion_words[0], (unsigned long)s->ai_words[10]);
    print_army_solver(s->army_solver_words, attribution);
    if (s->alloc_census_words[0]) {
        const uint32_t *w = s->alloc_census_words;
        say(L"  alloc_fix: hook_faults=%u fix_freed_blocks=%u fix_freed_bytes=%u fix_active_sites=%u\n",
            w[8], w[19], w[20], w[21]);
    }
    print_arena(s);
    print_overlay(s->overlay_words);
    print_mounted_officer(s->mounted_officer_words);
    print_anim_guard(s->anim_guard_words);
    print_drag_ladder(s->drag_ladder_words);
    print_wounded(s->wounded_words);
    print_ai_ctrl(s, r->cfg.ai_ctrl_flags);
    print_ai_poly(s->ai_prepass_words, s->ai_completion_words[0] ? s->ai_completion_words[0] : s->planner_walk_words[0], attribution);
    print_ai_record_test(s->ai_prepass_words + KNTWR_AI_POLY_WORDS, attribution);
    print_ai_claim_once(s->ai_ctrl_reuse_words);
    print_brain_target_cull(s->ai_ctrl_reuse_words);
    if (s->requested_mask & KNTWR_VISUAL) {
        const uint32_t *v = s->visual_words;
        say(L"  visual: calls=%lu sharded=%lu inline_fallbacks=%lu items_sum=%lu chunks=%lu ",
            (unsigned long)v[0], (unsigned long)v[1], (unsigned long)v[2], (unsigned long)v[3], (unsigned long)v[4]);
        if (attribution) say(L"sum_us_sharded=%lu sum_us_inline=%lu max_us=%lu ",
                             (unsigned long)v[5], (unsigned long)v[6], (unsigned long)v[7]);
        say(L"faults=%lu "
            L"last_fault_eip=0x%08lX last_fault_address=0x%08lX last_fault_item=0x%08lX "
            L"last_fault_index=%lu slot_va=0x%08lX arena_epochs=%lu arena_busy_fallbacks=%lu\n",
            (unsigned long)v[8], (unsigned long)v[9], (unsigned long)v[10], (unsigned long)v[11],
            (unsigned long)v[12], (unsigned long)v[13], (unsigned long)v[14], (unsigned long)v[15]);
    }
    for (i = 0; i < KNTWR_ALLOCATOR_THREADS; ++i) {
        const uint32_t *a = s->allocator_words + i * KNTWR_ALLOCATOR_ROW_WORDS;
        if (!a[0]) continue;
        say(L"  allocator %ls[%u]: result=0x%lX thread=%lu tls_before=0x%08lX tls_after=0x%08lX "
            L"exception=0x%08lX eip=0x%08lX address=0x%08lX tls_index=%lu\n",
            i == KNTWR_ALLOCATOR_THREADS - 1 ? L"ai" : L"pool", i,
            (unsigned long)a[0], (unsigned long)a[1], (unsigned long)a[2], (unsigned long)a[3],
            (unsigned long)a[4], (unsigned long)a[5], (unsigned long)a[6], (unsigned long)a[7]);
    }
    print_crash(s);
}

/* ------------------------------------------------------------------------------------------------ tick trace */
static const uint32_t k_site_callee_vas[KNTWR_TIMED_SITES] = KNTWR_SITE_CALLEE_VAS;
static uint64_t trace_qpc(uint32_t lo, uint32_t hi)
{
    return (uint64_t)lo | ((uint64_t)hi << 32);
}

/* The producer's written count is cumulative across battle/model tick resets.
   Unsigned subtraction also handles its uint32_t rollover. */
static void append_tick_log(Run *r, const kntwr_trace_storage *copy)
{
    const kntwr_trace_ring *p = &copy->trace;
    const uint32_t stride = sizeof(kntwr_trace_entry);
    TickLog *log = &r->tick_log;
    uint32_t added = p->written - log->written, start, i, needed;
    if (log->failed || !added) return;
    log->thread = copy->clock_thread;
    if (added > p->entries) {
        log->lost += added - p->entries;
        added = p->entries;
    }
    needed = log->count + added;
    if (needed > TICK_LOG_MAX_ENTRIES) needed = TICK_LOG_MAX_ENTRIES;
    if (needed > log->capacity) {
        uint32_t capacity = log->capacity ? log->capacity * 2u : KNTWR_TRACE_ENTRIES;
        if (capacity < needed) capacity = needed;
        if (capacity > TICK_LOG_MAX_ENTRIES) capacity = TICK_LOG_MAX_ENTRIES;
        if (r->opt.tick_log[0]) {
            uint8_t *entries = log->entries
                ? (uint8_t *)HeapReAlloc(GetProcessHeap(), 0, log->entries, (size_t)capacity * stride)
                : (uint8_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)capacity * stride);
            if (!entries) { log->failed = TRUE; errsay(L"unable to grow the tick log capture buffer.\n"); return; }
            log->entries = entries;
        }
        {
            /* The trailing scratch holds median calibration rates only during receipt output. */
            const size_t bytes = (size_t)capacity * (sizeof(TickClockRow) + sizeof(double));
            TickClockRow *rows = log->clocks ? (TickClockRow *)HeapReAlloc(GetProcessHeap(), 0, log->clocks, bytes)
                                             : (TickClockRow *)HeapAlloc(GetProcessHeap(), 0, bytes);
            if (!rows) { log->failed = TRUE; errsay(L"unable to grow the tick clocks buffer.\n"); return; }
            log->clocks = rows;
        }
        log->capacity = capacity;
    }
    start = (p->head + p->entries - added) % p->entries;
    for (i = 0; i < added; ++i) {
        const uint32_t slot = (start + i) % p->entries;
        const kntwr_trace_entry *e = &p->ring[slot];
        /* Chronological written deltas exclude old slots; guard the boundary
           identity as well, without scanning the entire accumulated run. */
        if (log->entries && log->count) {
            const kntwr_trace_entry *last = (const kntwr_trace_entry *)(log->entries + (log->count - 1u) * stride);
            if (e->tick == last->tick && e->qpc_start_lo == last->qpc_start_lo &&
                e->qpc_start_hi == last->qpc_start_hi) continue;
        }
        if (log->count == TICK_LOG_MAX_ENTRIES) ++log->lost;
        else {
            if (log->entries) {
                uint8_t *row = log->entries + log->count * stride;
                memcpy(row, e, sizeof *e);
            }
            if (log->clocks) {
                TickClockRow *row = &log->clocks[log->count];
                row->sample = copy->clocks[slot];
                row->tick = e->tick;
                row->thread = e->thread_id;
                row->wall_us = e->duration_us;
#define KNTWR_CAPTURE_CLOCK(id) row->stage_us[KNTWR_CLOCK_SITE_##id] = e->site_calls[id] ? e->site_us[id] : UINT32_MAX;
                KNTWR_CLOCK_SITES(KNTWR_CAPTURE_CLOCK)
#undef KNTWR_CAPTURE_CLOCK
                row->stage_us[KNTWR_CLOCK_AVOIDANCE] = (e->flags & 1u) ? row->sample.avoidance_us : UINT32_MAX;
            }
            ++log->count;
        }
    }
    log->written = p->written;
}

static BOOL read_trace(Run *r)
{
    TickTrace *t = r->trace;
    kntwr_trace_ring *p;
    uint32_t next;
    if (!r->active_generations) return TRUE;
    if (!t) return FALSE;
    next = t->current ^ 1u;
    p = &t->copies[next].trace;
    /* One read joins the ring and the requested same-index sidecars. */
    if (!remote_read(r->proc, r->dll_base + r->dll.trace_rva, &t->copies[next],
                     sizeof(kntwr_trace_storage)) ||
        p->abi != KNTWR_TRACE_ABI || p->size != sizeof *p ||
        p->entries != KNTWR_TRACE_ENTRIES || p->head >= p->entries)
        return FALSE;
    {
        uint32_t header[8];
        /* Reject a publication overlapping the copy; retry on the next poll.
           The runtime publishes head before written, so check their agreement. */
        if (p->head != p->written % p->entries ||
            !remote_read(r->proc, r->dll_base + r->dll.trace_rva, header, sizeof header) ||
            memcmp(header, p, sizeof header) != 0) return FALSE;
        append_tick_log(r, &t->copies[next]);
    }
    t->current = next;
    t->have = TRUE;
    return TRUE;
}

static void finalize_trace(Run *r)
{
    if (!r->trace || r->trace->finalized || !r->active_generations) return;
    if (!read_trace(r))
        say(L"Final tick trace read unavailable; using the last complete periodic copy if retained.\n");
    r->trace->finalized = TRUE;
}

static int compare_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

/* Nearest-rank percentiles, including the first interval (zero by ABI). */
static void trace_percentiles(uint32_t *values, uint32_t count, uint32_t out[4])
{
    if (!count) return;
    qsort(values, count, sizeof *values, compare_u32);
    out[0] = values[(count * 50u + 99u) / 100u - 1u];
    out[1] = values[(count * 90u + 99u) / 100u - 1u];
    out[2] = values[(count * 99u + 99u) / 100u - 1u];
    out[3] = values[count - 1u];
}

static void analyze_trace(TickTrace *t)
{
    const kntwr_trace_ring *p = &t->copies[t->current].trace;
    uint32_t i, start, rank, j;
    if (t->analyzed) return;
    t->count = p->written < p->entries ? p->written : p->entries;
    start = (p->head + p->entries - t->count) % p->entries;
    for (i = 0; i < t->count; ++i) {
        uint32_t index = (start + i) % p->entries;
        const kntwr_trace_entry *e = &p->ring[index];
        if (!i) t->first_tick = e->tick;
        t->last_tick = e->tick;
        t->scratch[i] = e->duration_us;
        t->duration_sum += e->duration_us;
        t->manager_sum += e->manager_us;
        t->ballistics_sum += e->ballistics_us;
        t->path_sum += e->path_us;
        for (j = 0; j < KNTWR_TIMED_SITES; ++j) {
            t->site_sum[j] += e->site_us[j];
            t->site_calls[j] += e->site_calls[j];
        }
        if (e->flags & 4u) ++t->timed_ticks;
        if (e->duration_us > 100000u) ++t->over100;
        if (e->duration_us > 150000u) ++t->over150;
        /* Descending duration; ties retain chronological order, not model-tick order
           (the model tick can restart on a later battle generation). */
        for (rank = 0; rank < t->top_count; ++rank)
            if (e->duration_us > p->ring[t->top[rank]].duration_us) break;
        if (rank < 16u) {
            if (t->top_count < 16u) ++t->top_count;
            for (j = t->top_count - 1u; j > rank; --j) t->top[j] = t->top[j - 1u];
            t->top[rank] = index;
        }
    }
    trace_percentiles(t->scratch, t->count, t->duration);
    for (i = 0; i < t->count; ++i) {
        const kntwr_trace_entry *e = &p->ring[(start + i) % p->entries];
        t->scratch[i] = e->interval_us;
        if ((uint64_t)e->duration_us * 2u > (uint64_t)t->duration[0] * 3u) {
            ++t->mod100[(e->tick % 100u) / 10u];
            ++t->mod10[e->tick % 10u];
        }
    }
    trace_percentiles(t->scratch, t->count, t->interval);
    /* Signed: do not hide overlapping sub-phase timings or observational skew. */
    t->remainder_sum = (int64_t)t->duration_sum - (int64_t)t->manager_sum -
                       (int64_t)t->ballistics_sum - (int64_t)t->path_sum;
    t->analyzed = TRUE;
}

static BOOL write_trace(Run *r)
{
    TickTrace *t = r->trace;
    const kntwr_trace_ring *p;
    uint32_t i, j;
    double share_scale;
    wchar_t path[MAXP + 16], tmp[MAXP + 20];
    HANDLE file;
    DWORD wrote, error = 0;
    if (!r->active_generations) return TRUE;
    if (!t || !t->have) {
        errsay(L"no complete tick trace snapshot is available after ACTIVE.\n");
        return FALSE;
    }
    analyze_trace(t);
    p = &t->copies[t->current].trace;
    share_scale = t->duration_sum ? 100.0 / (double)t->duration_sum : 0.0;
    say(L"Tick trace: %lu retained of %lu written; chronological first/last tick=%lu/%lu (live observational copy).\n",
        (unsigned long)t->count, (unsigned long)p->written, (unsigned long)t->first_tick, (unsigned long)t->last_tick);
    say(L"  QPC frequency: %I64u ticks/s; receipt tick_trace.ticks uses raw PresentMon --qpc_time coordinates.\n",
        (unsigned long long)trace_qpc(p->qpc_freq_lo, p->qpc_freq_hi));
    say(L"  QPC start/end spans the whole gate including AI slice/hold; duration_us below is tick-body time.\n");
    say(L"  Duration us p50/p90/p99/max: %lu / %lu / %lu / %lu\n"
        L"  Interval us p50/p90/p99/max: %lu / %lu / %lu / %lu\n",
        (unsigned long)t->duration[0], (unsigned long)t->duration[1], (unsigned long)t->duration[2], (unsigned long)t->duration[3],
        (unsigned long)t->interval[0], (unsigned long)t->interval[1], (unsigned long)t->interval[2], (unsigned long)t->interval[3]);
    say(L"  Duration sums us: total=%I64u manager=%I64u ballistics=%I64u path=%I64u remainder=%I64d\n"
        L"  Shares: manager=%.3f%% ballistics=%.3f%% path=%.3f%% remainder=%.3f%%; ticks >100ms=%lu >150ms=%lu\n",
        (unsigned long long)t->duration_sum, (unsigned long long)t->manager_sum,
        (unsigned long long)t->ballistics_sum, (unsigned long long)t->path_sum, (long long)t->remainder_sum,
        t->manager_sum * share_scale, t->ballistics_sum * share_scale,
        t->path_sum * share_scale, t->remainder_sum * share_scale,
        (unsigned long)t->over100, (unsigned long)t->over150);
    say(L"  Inclusive sites: %lu timed ticks; shares of all %lu retained tick durations.\n"
        L"  Each call is timed and counted; site 2 includes sites 16..25; totals overlap gate timings.\n"
        L"    site callee sum_us calls duration_share\n",
        (unsigned long)t->timed_ticks, (unsigned long)t->count);
    for (i = 0; i < KNTWR_TIMED_SITES; ++i)
        say(L"    %2lu 0x%06lX %I64u %I64u %.3f%%\n", (unsigned long)i, (unsigned long)k_site_callee_vas[i],
            (unsigned long long)t->site_sum[i], (unsigned long long)t->site_calls[i], t->site_sum[i] * share_scale);
    say(L"  Longest ticks (us): tick duration interval manager ballistics path\n");
    for (i = 0; i < t->top_count; ++i) {
        const kntwr_trace_entry *e = &p->ring[t->top[i]];
        say(L"    %lu %lu %lu %lu %lu %lu\n", (unsigned long)e->tick, (unsigned long)e->duration_us,
            (unsigned long)e->interval_us, (unsigned long)e->manager_us, (unsigned long)e->ballistics_us, (unsigned long)e->path_us);
        say(L"      Sites (index:callee=us/calls):");
        for (j = 0; j < KNTWR_TIMED_SITES; ++j)
            say(L" %lu:0x%06lX=%lu/%lu", (unsigned long)j, (unsigned long)k_site_callee_vas[j],
                (unsigned long)e->site_us[j], (unsigned long)e->site_calls[j]);
        say(L"\n");
    }
    say(L"  Periodicity for duration >1.5 x p50: tick%%100 range count | tick%%10 count\n");
    for (i = 0; i < 10; ++i)
        say(L"    %2lu-%2lu %lu | %lu %lu\n", (unsigned long)(i * 10u), (unsigned long)(i * 10u + 9u),
            (unsigned long)t->mod100[i], (unsigned long)i, (unsigned long)t->mod10[i]);
    if (!r->opt.receipt[0]) {
        say(L"No --receipt path: tick trace printed only; no binary written.\n");
        return TRUE;
    }
    _snwprintf_s(path, MAXP + 16, _TRUNCATE, L"%ls.ticks.bin", r->opt.receipt);
    _snwprintf_s(tmp, MAXP + 20, _TRUNCATE, L"%ls.tmp", path);
    file = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        win_fail(L"creating the tick trace temp file", GetLastError());
        return FALSE;
    }
    if (!WriteFile(file, p, sizeof *p, &wrote, NULL) || wrote != sizeof *p || !FlushFileBuffers(file))
        error = GetLastError() ? GetLastError() : ERROR_WRITE_FAULT;
    CloseHandle(file);
    if (!error && !MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        error = GetLastError();
    if (error) {
        DeleteFileW(tmp);
        win_fail(L"writing the tick trace", error);
        return FALSE;
    }
    say(L"Tick trace written: %ls (%lu bytes, verbatim LE header + ring).\n", path, (unsigned long)sizeof *p);
    return TRUE;
}

/* Little-endian 20-byte header followed by count chronological ABI entries. */
static BOOL write_tick_log(Run *r)
{
    const TickLog *log = &r->tick_log;
    struct {
        char magic[8];
        uint32_t abi, entry_size, count;
    } header = {{'N', 'T', 'W', '2', 'T', 'L', 'O', 'G'},
                KNTWR_TRACE_ABI, sizeof(kntwr_trace_entry), 0};
    wchar_t tmp[MAXP + 8];
    HANDLE file;
    DWORD wrote, error = 0, bytes;
    if (!r->opt.tick_log[0]) return TRUE;
    header.count = log->count;
    bytes = log->count * header.entry_size;
    _snwprintf_s(tmp, MAXP + 8, _TRUNCATE, L"%ls.tmp", r->opt.tick_log);
    file = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        win_fail(L"creating the tick log temp file", GetLastError());
        return FALSE;
    }
    if (!WriteFile(file, &header, sizeof header, &wrote, NULL) || wrote != sizeof header ||
        (bytes && (!WriteFile(file, log->entries, bytes, &wrote, NULL) || wrote != bytes)) ||
        !FlushFileBuffers(file))
        error = GetLastError() ? GetLastError() : ERROR_WRITE_FAULT;
    CloseHandle(file);
    if (!error && !MoveFileExW(tmp, r->opt.tick_log, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        error = GetLastError();
    if (error) {
        DeleteFileW(tmp);
        win_fail(L"writing the tick log", error);
        return FALSE;
    }
    say(L"Tick log written: %ls (%lu entries, %I64u lost).\n", r->opt.tick_log,
        (unsigned long)log->count, (unsigned long long)log->lost);
    return !log->failed;
}

static const char *const k_collide_metrics[KNTWR_COLLIDE_WORDS] = {
    "stage_calls", "solver_ticks", "fallback_ticks", "capacity_fallbacks", "layout_fallbacks",
    "sticky_fallbacks", "records", "cells", "pairs", "contacts", "callbacks",
    "gather_us", "bin_us", "pairs_us", "apply_us", "worklist_plan_us", "stage_us", "max_stage_us",
    "faults", "rebuilds", "redistributions", "label_changes", "worker_chunks", "inline_chunks",
    "max_pairs", "max_records", "node_fallbacks", "pool_fallbacks", "arena_fallbacks",
    "last_exception", "owner_continuations", "eligible_queries",
    "diagnostic_reason", "diagnostic_record", "diagnostic_node", "diagnostic_type",
    "diagnostic_vtable", "diagnostic_owner", "diagnostic_payload", "diagnostic_id",
    "diagnostic_cell", "diagnostic_expected_record", "native_queries", "unsupported_cells",
    "shaped_pairs", "gather_thread_us", "bin_thread_us", "pairs_thread_us", "apply_thread_us",
    "worklist_plan_thread_us", "audit_us", "store_us", "redistribute_us", "callback_us", "reduction_us",
    "thread_clock_failures", "store_thread_us", "redistribute_thread_us", "callback_thread_us",
    "reduction_thread_us", "audit_thread_us"
};
/* Derived per-solver-tick phase costs: wall = QPC word, thread = GetThreadTimes CPU word (-1 = none), nested_in = enclosing timer. */
static const struct { const char *name; int wall; int thread; const char *nested_in; } k_collide_phases[] = {
    {"gather", 11, 45, NULL}, {"bin", 12, 46, NULL}, {"pairs", 13, 47, NULL}, {"apply", 14, 48, NULL},
    {"worklist_plan", 15, 49, NULL}, {"stage", 16, -1, NULL},
    {"audit", 50, 60, "bin"}, {"store", 51, 56, "apply"}, {"redistribute", 52, 57, "apply"},
    {"callback", 53, 58, "apply"}, {"reduction", 54, 59, "apply"}
};
static const char *const k_loco_metrics[KNTWR_LOCO_WORDS] = { KNTWR_LOCO_WORD_LABELS };
static const char *const k_loco_grid_metrics[KNTWR_LOCO_GRID_WORDS] = { KNTWR_LOCO_GRID_LABELS };
static const char *const k_loco_parallel_metrics[KNTWR_LOCO_PARALLEL_WORDS] = { KNTWR_LOCO_PARALLEL_LABELS };
static const char *const k_loco_owned_metrics[KNTWR_LOCO_OWNED_WORDS] = { KNTWR_LOCO_OWNED_LABELS };
static const char *const k_loco_owned_detail_metrics[KNTWR_LOCO_OWNED_DETAIL_WORDS] = { KNTWR_LOCO_OWNED_DETAIL_LABELS };
static const char *const k_loco_owned_phase_metrics[KNTWR_LOCO_OWNED_PHASE_WORDS] = { KNTWR_LOCO_OWNED_PHASE_LABELS };
static const char *const k_loco_owned_load_metrics[KNTWR_LOCO_OWNED_LOAD_WORDS] = { KNTWR_LOCO_OWNED_LOAD_LABELS };
static const char *const k_loco_grid_v2_metrics[KNTWR_LOCO_GRID_V2_WORDS] = { KNTWR_LOCO_GRID_V2_LABELS };
static const char *const k_loco_cw_metrics[KNTWR_LOCO_CW_WORDS] = { KNTWR_LOCO_CW_LABELS };
static const char *const k_loco_grid_build_metrics[KNTWR_LOCO_GRID_BUILD_WORDS] = { KNTWR_LOCO_GRID_BUILD_LABELS };
static const char *const k_collide_source_metrics[KNTWR_COLLIDE_SOURCE_WORDS] = { "source", "native_stages", "owned_stages", "owned_refusals" };
static const char *const k_memory_metrics[KNTWR_MEMORY_WORDS] = { KNTWR_MEMORY_WORD_LABELS };
static void print_memory(const Run *r)
{
    unsigned i;
    if (!r->have_status) return;
    say(L"memory: activation-sized storage; VA total floor=%luMiB, hole floor=%luMiB; 2 consecutive low VA samples trigger native LOCO/COLLIDE fallback; automatic recovery after sustained headroom returns\n",
        (unsigned long)(r->last.memory_words[KNTWR_MEM_FLOOR_BYTES] >> 20),
        (unsigned long)(r->last.memory_words[KNTWR_MEM_HOLE_FLOOR_BYTES] >> 20));
    for (i = 0; i < KNTWR_MEMORY_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_memory_metrics[i], (unsigned long)r->last.memory_words[i], (i+1)%4 ? L" " : L"\n");
    if (KNTWR_MEMORY_WORDS % 4) say(L"\n");
    if(r->last.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK])
        say(L"  Budget fallback mask=0x%08lX (latch_reason=%lu: %ls); retired arenas=%lu; released LOCO=%lu COLLIDE=%lu bytes; LOCO breakdown retains last allocation\n",
            (unsigned long)r->last.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK],
            (unsigned long)r->last.memory_words[KNTWR_MEM_LATCH_REASON],
            r->last.memory_words[KNTWR_MEM_LATCH_REASON] == KNTWR_LATCH_REASON_HOLE ? L"hole" :
            (r->last.memory_words[KNTWR_MEM_LATCH_REASON] == KNTWR_LATCH_REASON_TOTAL ? L"total" : L"none"),
            (unsigned long)r->last.memory_words[KNTWR_MEM_BUDGET_RELEASES],
            (unsigned long)r->last.memory_words[KNTWR_MEM_RELEASED_LOCO_BYTES],
            (unsigned long)r->last.memory_words[KNTWR_MEM_RELEASED_COLLIDE_BYTES]);
}
static void print_loco(const Run *r)
{
    const uint32_t *w = r->last.loco_words;
    unsigned i;
    if (!(r->opt.mask & KNTWR_LOCO)) return;
    if (!r->have_status) { say(L"loco: no runtime status observed.\n"); return; }
    say(L"loco: site 13 (0x531AF0); private movement workers, owner-only publication.\n");
    for (i = 0; i < KNTWR_LOCO_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_metrics[i], (unsigned long)w[i], (i+1)%4 ? L" " : L"\n");
    if (KNTWR_LOCO_WORDS % 4) say(L"\n");
    say(L"  admitted %.3f%% of entity occurrences; cloned=%lu native=%lu; us sums are wall time inside the stage (admitted, rejected, dispatch)\n",
        w[2] ? 100.0*w[3]/w[2] : 0.0, (unsigned long)w[27], (unsigned long)w[28]);
    say(L"loco.grid: owned grid v2 published at site-13 exit; combined COLLIDE borrows the published view.\n");
    for (i = 0; i < KNTWR_LOCO_GRID_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_grid_metrics[i], (unsigned long)r->last.loco_grid_words[i], (i+1)%4 ? L" " : L"\n");
    for (i = 0; i < KNTWR_LOCO_GRID_V2_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_grid_v2_metrics[i], (unsigned long)r->last.loco_grid_v2_words[i], (i+1)%4 ? L" " : L"\n");
    say(L"loco.grid_build: incremental; owner-QPC microseconds summed over successful builds.\n");
    for (i = 0; i < KNTWR_LOCO_GRID_BUILD_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_grid_build_metrics[i], (unsigned long)r->last.loco_grid_build_words[i], (i+1)%4 ? L" " : L"\n");
    say(L"loco.class_wrapper: census of the 0x132BA04 occurrences refused as needs_class_wrapper (pre-step, children, aim state, child vtables)\n");
    for (i = 0; i < KNTWR_LOCO_CW_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_cw_metrics[i], (unsigned long)r->last.loco_cw_words[i], (i+1)%4 ? L" " : L"\n");
    for (i = 0; i < KNTWR_LOCO_PARALLEL_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_parallel_metrics[i], (unsigned long)r->last.loco_parallel_words[i], (i+1)%4 ? L" " : L"\n");
    say(L"loco.owned: one dispatch per stage, entity-range chunks claimed atomically by the pool; counters cumulative modulo 2^32; unsupported occurrences are refused to the owner before irreversible writes\n");
    for (i = 0; i < KNTWR_LOCO_OWNED_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_owned_metrics[i], (unsigned long)r->last.loco_owned_words[i], (i+1)%4 ? L" " : L"\n");
    if (r->last.loco_owned_words[31])
        say(L"  active_worker_share=%.3f%% (%lu direct + %lu battle / %lu A1!=0 mover occurrences); PROFILE outer site 13 is the timing acceptance bracket\n",
            100.0 * ((double)r->last.loco_owned_words[2] + r->last.loco_owned_words[3]) / r->last.loco_owned_words[31],
            (unsigned long)r->last.loco_owned_words[2], (unsigned long)r->last.loco_owned_words[3],
            (unsigned long)r->last.loco_owned_words[31]);
    say(L"loco.owned.detail: quiet_enabled=%lu; staging initial/result A3==0, clamp callback, class and unit-blocked splits, F0 census\n",
        (unsigned long)r->last.loco_owned_detail_words[1]);
    for (i = 0; i < KNTWR_LOCO_OWNED_DETAIL_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_owned_detail_metrics[i], (unsigned long)r->last.loco_owned_detail_words[i], (i+1)%4 ? L" " : L"\n");
    say(L"loco.owned.phase: stage/dispatch/chunk timings\n");
    for (i = 0; i < KNTWR_LOCO_OWNED_PHASE_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_owned_phase_metrics[i], (unsigned long)r->last.loco_owned_phase_words[i], (i+1)%4 ? L" " : L"\n");
    say(L"loco.owned.load: activation-only scene/catalog/participants/prefaulted arena; Stage never prepares or grows storage; fused participant CPU remains under quiet\n");
    for (i = 0; i < KNTWR_LOCO_OWNED_LOAD_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_loco_owned_load_metrics[i], (unsigned long)r->last.loco_owned_load_words[i], (i+1)%4 ? L" " : L"\n");
    if (w[2])
        say(L"  worker share %.3f%% of active occurrences (%.3f%% of serial-admitted); worker=%lu NeedsOwner=%lu; caller-executed chunks are included in worker-kernel entities\n",
            100.0*r->last.loco_parallel_words[3]/w[2],
            w[3] ? 100.0*r->last.loco_parallel_words[3]/w[3] : 0.0,
            (unsigned long)r->last.loco_parallel_words[3], (unsigned long)r->last.loco_parallel_words[4]);
    if (w[1])
        say(L"  inclusive LOCO gate mean %.3f ms versus supplied 12 ms reference (%.3fx); PROFILE site 13 is the separate outer bracket, not this inner gate sum\n",
            (double)w[23]/w[1]/1000.0, (double)w[23]/w[1]/12000.0);
}

static void print_capacity(const Run *r)
{
    static const char *const names[KNTWR_CAPACITY_WORDS] = { KNTWR_CAPACITY_LABELS };
    const uint32_t *c = r->last.collision_words;
    unsigned i;
    if (!r->have_status) return;
    say(L"  large_battle=ON (immutable pre-battle schema; shared entity serials include secondary entities)\n");
    say(L"capacity guards: collision registry counts (not men or total gameplay entities); next serial = max assigned + 1\n  ");
    for (i = 0; i < KNTWR_CAPACITY_WORDS; ++i) say(L"%hs=%lu ", names[i], (unsigned long)r->last.capacity_words[i]);
    say(L"\n  identity_mode=%ls\n",
        (r->last.capacity_words[KNTWR_CAP_GUARD_ACTIVE_BITS]&4u)
            ? L"full-32-bit native-chain audit; complete collision workload; outer PROFILE timing retained"
            : L"legacy low-domain native query behavior");
    say(L"\n  guarded_rebuilds=%lu avoid_allocs=%lu avoid_frees=%lu serial_refusals=%lu active_bitmap_bytes=%lu\n",
        (unsigned long)c[27], (unsigned long)c[28], (unsigned long)c[29], (unsigned long)c[30], (unsigned long)c[31]);
}

static void print_collide(const Run *r)
{
    const uint32_t *w = r->last.collide_words;
    unsigned i;
    if (!(r->opt.mask & KNTWR_COLLIDE)) return;
    if (!r->have_status) {
        say(L"collide: no runtime status observed.\n");
        return;
    }
    say(L"collide: Phase B; cumulative modulo-2^32 counters since activation\n"
        L"  parallel private numeric reduction; fully supported stages: ordered live redistribution + conditional sequential MAX\n"
        L"  over private labels, then ONE parallel store pass (numeric sums + dirty final labels + processed bytes), then a serial\n"
        L"  timed callback pass (callbacks see final processed bytes, velocities, labels and numeric sums); mixed unsupported stages\n"
        L"  parallel-commit numeric sums first, then keep owner per-record native queries\n"
        L"  with interleaved redistribution/callbacks. Native chain audit = parallel read-only pass, per-chunk SEH whole-stage fallback.\n"
        L"  diagnostics = first offending node snapshot, not per-tick averages; reason 0 = none\n"
        L"  record 131072 = no known context; cell 0xFFFFFFFF = unmappable; vtable = known current record\n"
        L"  reason 10 = owner absent from known primary/secondary registries; expected_record is validation context\n"
        L"  native_queries = unsupported original per-record calls; cells = occupied CSR cells (compact counting histogram)\n"
        L"  owner_continuations = postcommit callback-fault stages; solver suffix numerics are never reapplied\n"
        L"  solver_ticks may be all-native; pairs/contacts/callbacks exclude native query internals\n"
        L"  records = all worklist entries; eligible_queries = entry-snapshot +30 != 0 and (flags & 3) != 0\n"
        L"  shaped_pairs = original 0x81A670 calls with >=1 nonnull shape pointer (unshaped circles bypass it)\n"
        L"  *_thread_us = GetThreadTimes user+kernel CPU aggregated over owner+workers, not summed QPC; coarse resolution\n");
    for (i = 0; i < KNTWR_COLLIDE_WORDS; ++i) {
        if (i == 29 || (i >= 34 && i <= 41))
            say(L"  %hs=0x%08lX%ls", k_collide_metrics[i], (unsigned long)w[i], (i+1)%4 ? L" " : L"\n");
        else
            say(L"  %hs=%lu%ls", k_collide_metrics[i], (unsigned long)w[i], (i+1)%4 ? L" " : L"\n");
    }
    if (KNTWR_COLLIDE_WORDS % 4) say(L"\n");
    say(L"collide.source: 0=none, 1=native-audit, 2=owned; missing owned view falls back before writes\n");
    for (i = 0; i < KNTWR_COLLIDE_SOURCE_WORDS; ++i)
        say(L"  %hs=%lu%ls", k_collide_source_metrics[i], (unsigned long)r->last.collide_source_words[i], (i+1)%4 ? L" " : L"\n");
    {
        static const char *const contact_labels[KNTWR_COLLIDE_CONTACT_WORDS] = { KNTWR_COLLIDE_CONTACT_WORD_LABELS };
        const uint32_t *c = r->last.collide_contact_words;
        say(L"collide.contact (vtables/slot are image-relative VAs):\n");
        for (i = 0; i < KNTWR_COLLIDE_CONTACT_WORDS; ++i) {
            if (i >= 34 && i <= 36)
                say(L"  %hs=0x%08lX%ls", contact_labels[i], (unsigned long)c[i], (i+1)%4 ? L" " : L"\n");
            else
                say(L"  %hs=%lu%ls", contact_labels[i], (unsigned long)c[i], (i+1)%4 ? L" " : L"\n");
        }
        if (KNTWR_COLLIDE_CONTACT_WORDS % 4) say(L"\n");
        say(L"  plan_thread_us = per-chunk QPC occupancy summed over owner+workers (elapsed incl. preemption, not CPU time); plan_thread_us/plan_us = plan parallelism\n");
    }
    say(L"  per solver tick (denominator solver_ticks=%lu, NOT stage_calls=%lu which includes fallbacks):\n",
        (unsigned long)w[1], (unsigned long)w[0]);
    if (w[1]) {
        for (i = 0; i < sizeof k_collide_phases/sizeof k_collide_phases[0]; ++i) {
            say(L"    %hs: wall=%.3f us", k_collide_phases[i].name, (double)w[k_collide_phases[i].wall]/w[1]);
            if (k_collide_phases[i].thread >= 0)
                say(L" thread_cpu=%.3f us", (double)w[k_collide_phases[i].thread]/w[1]);
            if (k_collide_phases[i].nested_in) say(L" (nested in %hs; not additive)", k_collide_phases[i].nested_in);
            say(L"\n");
        }
    } else {
        say(L"    n/a: no completed solver tick\n");
    }
    say(L"    shaped_pairs: total=%lu", (unsigned long)w[44]);
    if (w[1]) say(L" per_solver_tick=%.3f", (double)w[44]/w[1]);
    say(L"\n  thread_clock_failures=%lu%ls\n", (unsigned long)w[55],
        w[55] ? L" (thread CPU totals are incomplete)" : L"");
}

/* ------------------------------------------------------------------------------------------------ receipt */
typedef struct Sb {
    char *p;
    size_t len, cap;
    BOOL oom;
} Sb;

static void sb_put(Sb *b, const char *s, size_t n)
{
    if (b->oom) return;
    if (b->len + n + 1 > b->cap) {
        b->oom = TRUE;
        return;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = 0;
}

static void sb_fmt(Sb *b, const char *fmt, ...)
{
    char tmp[2048];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = _vsnprintf_s(tmp, sizeof tmp, _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n > 0) sb_put(b, tmp, (size_t)n);
    else if (n < 0) b->oom = TRUE;
}

static void sb_wstr(Sb *b, const wchar_t *s)
{
    static char u8[MAXP * 4];
    char esc[8];
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, u8, (int)sizeof u8, NULL, NULL);
    int i;
    sb_put(b, "\"", 1);
    for (i = 0; n > 0 && i < n - 1; ++i) {
        unsigned char c = (unsigned char)u8[i];
        if (c == '"' || c == '\\') { esc[0] = '\\'; esc[1] = (char)c; sb_put(b, esc, 2); }
        else if (c < 0x20) { _snprintf_s(esc, sizeof esc, _TRUNCATE, "\\u%04x", c); sb_put(b, esc, 6); }
        else sb_put(b, (const char *)&c, 1);
    }
    sb_put(b, "\"", 1);
}

static void sb_orders(Sb *b, UnitOrderCollector *c)
{
    const OrderStream *s=c->stream;
    sb_fmt(b,"  \"unit_order_trace\":{\"path\":");
    sb_wstr(b,c->path);
    sb_fmt(b,",\"events\":%u,\"battles\":%ld,\"dropped\":%ld,\"faults\":%ld,\"io_failed\":%s,"
           "\"near_distance\":5,\"halt_ticks_exclusive\":30,\"ai_units\":[",
           c->events,s->battles,s->dropped,s->faults,c->failed ? "true":"false");
    for (uint32_t i=0;i<c->size;++i) {
        UnitOrderStats *u=c->rows+i;
        sb_fmt(b,"%s{\"battle\":%u,\"unit\":%u,\"alliance\":%u,\"orders\":%u,\"actions\":%u,\"moves\":%u,"
               "\"transitions\":%u,\"target_changes\":%u,\"reissues\":%u,\"stutters\":%u,",
               i ? ",":"",u->battle,u->unit,u->alliance,u->orders,u->actions,u->moves,u->transitions,u->targets,u->issues,u->stutters);
        if (u->moves>1) {
            const uint32_t n=u->moves-1;
            if (u->dirty) {
                qsort(u->intervals,n,sizeof(uint32_t),order_delta_compare);
                u->dirty=FALSE;
            }
            sb_fmt(b,"\"min_move_ticks\":%u,\"median_move_ticks\":%.1f}",u->intervals[0],
                   ((double)u->intervals[(n-1)/2]+u->intervals[n/2])*0.5);
        } else sb_fmt(b,"\"min_move_ticks\":null,\"median_move_ticks\":null}");
    }
    sb_fmt(b,"]},\n");
}

/* A short ASCII/ANSI diagnostic (the gameplay patch's error buffers) as a JSON string. */
static void sb_astr(Sb *b, const char *s)
{
    wchar_t w[256];
    if (MultiByteToWideChar(CP_ACP, 0, s, -1, w, 256) <= 0) w[0] = 0;
    sb_wstr(b, w);
}

static void iso_time(const FILETIME *ft, char *out, size_t n)
{
    SYSTEMTIME st;
    if (FileTimeToSystemTime(ft, &st))
        _snprintf_s(out, n, _TRUNCATE, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour,
                    st.wMinute, st.wSecond, st.wMilliseconds);
    else
        _snprintf_s(out, n, _TRUNCATE, "unknown");
}

static void sb_mask(Sb *b, uint32_t m)
{
    size_t i, c = 0;
    sb_put(b, "[", 1);
    for (i = 0; i < NFEATURES; ++i)
        if (m & k_features[i].bit) sb_fmt(b, "%s\"%s\"", c++ ? "," : "", k_features[i].jname);
    sb_put(b, "]", 1);
}

/* Recalibrate from the entire retained run, not the most recent ring window.
   Cycle rates vary with core and power state: this estimates off-CPU time,
   not an OS scheduling trace. Inclusive stage times must not be added. */
static int compare_rate(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static uint32_t off_cpu_us(uint32_t wall, uint64_t cycles, double rate)
{
    const double cpu = (double)cycles / rate;
    return cpu >= wall ? 0u : (uint32_t)(wall - cpu + 0.5);
}

typedef struct ClockTotals {
    uint32_t ticks, cycle_samples, fault_samples, ticks_with_faults;
    uint64_t wall, cycles, off, faults;
} ClockTotals;

static void sb_clock_totals(Sb *b, const ClockTotals *s)
{
    sb_fmt(b, "{\"ticks\":%u,\"wall_us\":%I64u,\"cycles\":%I64u,\"off_cpu_us\":%I64u,"
           "\"page_faults\":%I64u,\"cycle_samples\":%u,\"fault_samples\":%u,\"ticks_with_faults\":%u}",
           s->ticks, s->wall, s->cycles, s->off, s->faults, s->cycle_samples, s->fault_samples, s->ticks_with_faults);
}

static void sb_tick_clocks(Sb *b, const Run *r)
{
    const TickLog *log = &r->tick_log;
    ClockTotals sums[3] = {0};
    uint32_t bins[5] = {0}, worst[32], kept = 0, n = 0, i, j;
    uint64_t excess = 0, off_excess = 0, off_excess_faults = 0;
    double rate = 0;
    if (log->count) {
        double *rates = (double *)(log->clocks + log->capacity);
        for (i = 0; i < log->count; ++i) {
            const TickClockRow *row = &log->clocks[i];
            if ((row->sample.valid & KNTWR_CLOCK_CYCLES) && row->wall_us && row->sample.cycles)
                rates[n++] = (double)row->sample.cycles / row->wall_us;
        }
        if (n) {
            qsort(rates, n, sizeof *rates, compare_rate);
            rate = (rates[(n-1)/2] + rates[n/2]) * 0.5;
        }
    }
    for (i = 0; i < log->count; ++i) {
        const TickClockRow *row = &log->clocks[i];
        const kntwr_tick_clock *c = &row->sample;
        const BOOL slow = row->wall_us > 100000u;
        const BOOL measured = (c->valid & KNTWR_CLOCK_CYCLES) && rate > 0;
        const uint32_t off = measured ? off_cpu_us(row->wall_us, c->cycles, rate) : 0;
        if (measured) ++bins[off < 1000 ? 0 : off < 5000 ? 1 : off < 20000 ? 2 : off < 50000 ? 3 : 4];
        for (j = 0; j <= 1; ++j) {
            ClockTotals *s = &sums[j ? (slow ? 1 : 2) : 0];
            ++s->ticks;
            s->wall += row->wall_us;
            if (measured) { ++s->cycle_samples; s->cycles += c->cycles; s->off += off; }
            if (c->valid & KNTWR_CLOCK_FAULTS) {
                ++s->fault_samples;
                s->faults += c->faults;
                s->ticks_with_faults += c->faults != 0;
            }
        }
        if (slow) {
            const uint32_t over = row->wall_us - 100000u;
            const uint32_t covered = off < over ? off : over;
            excess += over;
            off_excess += covered;
            if ((c->valid & KNTWR_CLOCK_FAULTS) && c->faults) off_excess_faults += covered;
        }
        j = kept;
        while (j && log->clocks[worst[j-1]].wall_us < row->wall_us) {
            if (j < _countof(worst)) worst[j] = worst[j-1];
            --j;
        }
        if (j < _countof(worst)) worst[j] = i;
        if (kept < _countof(worst)) ++kept;
    }
    sb_fmt(b, "  \"tick_clocks\": {\"enabled\":true,\"lost\":%I64u,\"median_cycles_per_us\":%.6f,\"calibration_ticks\":%u,"
           "\"page_fault_scope\":\"process-wide, soft+hard, correlation only\",\"thread\":", log->lost, rate, n);
    if (log->thread.id) {
        const kntwr_clock_thread *t = &log->thread;
        sb_fmt(b, "{\"id\":%u,\"priority\":%d,\"boost_disabled\":%s,\"process_priority_class\":%u,\"changed\":%s}",
               t->id, t->priority, t->boost_disabled < 0 ? "null" : t->boost_disabled ? "true" : "false",
               t->process_class, t->changed ? "true" : "false");
    } else sb_fmt(b, "null");
    sb_fmt(b, ",\"totals\":"); sb_clock_totals(b, &sums[0]);
    sb_fmt(b, ",\"over_100ms\":"); sb_clock_totals(b, &sums[1]);
    sb_fmt(b, ",\"at_or_under_100ms\":"); sb_clock_totals(b, &sums[2]);
    sb_fmt(b, ",\"excess_us\":%I64u,\"off_cpu_excess_us\":%I64u,\"off_cpu_excess_with_faults_us\":%I64u,"
           "\"off_cpu_ms\":{\"under_1\":%u,\"1_to_5\":%u,\"5_to_20\":%u,\"20_to_50\":%u,\"50_plus\":%u},\"worst\":[",
           excess, off_excess, off_excess_faults, bins[0], bins[1], bins[2], bins[3], bins[4]);
    for (i = 0; i < kept; ++i) {
#define KNTWR_CLOCK_NAME(id) "site" #id,
        static const char *const names[] = { KNTWR_CLOCK_SITES(KNTWR_CLOCK_NAME) "avoidance" };
#undef KNTWR_CLOCK_NAME
        const TickClockRow *row = &log->clocks[worst[i]];
        const kntwr_tick_clock *c = &row->sample;
        sb_fmt(b, "%s{\"tick\":%u,\"thread\":%u,\"wall_us\":%u,\"page_faults\":", i ? "," : "", row->tick, row->thread, row->wall_us);
        if (c->valid & KNTWR_CLOCK_FAULTS) sb_fmt(b, "%u", c->faults); else sb_fmt(b, "null");
        if ((c->valid & KNTWR_CLOCK_CYCLES) && rate > 0)
            sb_fmt(b, ",\"cycles\":%I64u,\"off_cpu_us\":%u", c->cycles, off_cpu_us(row->wall_us, c->cycles, rate));
        else sb_fmt(b, ",\"cycles\":null,\"off_cpu_us\":null");
        sb_fmt(b, ",\"stages\":{");
        for (j = 0; j < KNTWR_CLOCK_STAGE_COUNT; ++j) {
            const uint32_t wall = row->stage_us[j];
            sb_fmt(b, "%s\"%s\":", j ? "," : "", names[j]);
            if (wall == UINT32_MAX || (c->stage_failed & (1u << j)) || !rate) sb_fmt(b, "null");
            else sb_fmt(b, "{\"wall_us\":%u,\"cycles\":%I64u,\"off_cpu_us\":%u}", wall, c->stage_cycles[j],
                        off_cpu_us(wall, c->stage_cycles[j], rate));
        }
        sb_fmt(b, "}}");
    }
    sb_fmt(b, "]},\n");
}

static void sb_tick_log(Sb *b, const Run *r)
{
    const TickLog *log = &r->tick_log;
    uint32_t i;
    if (!r->opt.tick_log[0]) return;
    sb_fmt(b, "  \"tick_log\": {\"file\":");
    sb_wstr(b, r->opt.tick_log);
    sb_fmt(b, ",\"count\":%lu,\"lost\":%I64u},\n  \"tick_log_summary\": [",
           (unsigned long)log->count, (unsigned long long)log->lost);
    for (i = 0; i < log->count; ++i) {
        const kntwr_trace_entry *e = (const kntwr_trace_entry *)(log->entries + i * sizeof(kntwr_trace_entry));
        sb_fmt(b, "%s{\"tick\":%lu,\"qpc_start\":%I64u,\"qpc_end\":%I64u,"
               "\"duration_us\":%lu,\"interval_us\":%lu,\"site5_us\":%lu,\"site6_us\":%lu,"
               "\"site13_us\":%lu,\"site18_us\":%lu,\"site33_us\":%lu,\"site34_us\":%lu}",
               i ? "," : "", (unsigned long)e->tick,
               (unsigned long long)trace_qpc(e->qpc_start_lo, e->qpc_start_hi),
               (unsigned long long)trace_qpc(e->qpc_end_lo, e->qpc_end_hi),
               (unsigned long)e->duration_us, (unsigned long)e->interval_us,
               (unsigned long)e->site_us[5], (unsigned long)e->site_us[6],
               (unsigned long)e->site_us[13], (unsigned long)e->site_us[18],
               (unsigned long)e->site_us[33], (unsigned long)e->site_us[34]);
    }
    sb_fmt(b, "],\n");
}

static const char *const k_profile_modules[KNTWR_PROFILE_MODULE_COUNT] = {
    "main_image", "kntwr", "d3d9", "driver", "ntdll", "kernel32", "tbb", "msvcr", "other"
};
static const char *const k_profile_phases[KNTWR_PROFILE_MAIN_PHASES] = { "A1", "B", "C", "A2" };
static const uint32_t k_profile_phase_order[KNTWR_PROFILE_MAIN_PHASES] = {
    KNTWR_PROFILE_PHASE_A1, KNTWR_PROFILE_PHASE_A2, KNTWR_PROFILE_PHASE_B, KNTWR_PROFILE_PHASE_C
};

static void sb_profile_modules(Sb *b, const Run *r)
{
    const kntwr_profile_status *p = &r->profile;
    uint32_t phase, index, module;
    if (!r->have_profile) {
        sb_fmt(b, "  \"main_thread_profile\": null,\n");
        return;
    }
    sb_fmt(b, "  \"main_thread_profile\": {\"abi\": %lu, \"thread_id\": %lu, \"post_tick_ms\": %lu, \"start_tick_ms\": %lu, "
           "\"module_refresh_failed\": %lu, \"module_omitted\": %lu, \"phases\": [",
           (unsigned long)p->abi, (unsigned long)p->main_thread_id, (unsigned long)p->main_post_tick_ms,
           (unsigned long)p->main_start_tick_ms, (unsigned long)p->module_refresh_failed, (unsigned long)p->module_omitted);
    for (index = 0; index < KNTWR_PROFILE_MAIN_PHASES; ++index) {
        phase = k_profile_phase_order[index];
        sb_fmt(b, "%s{\"phase\": \"%s\", \"samples\": %lu, \"wait_samples\": %lu, \"modules\": {",
               index ? "," : "", k_profile_phases[phase], (unsigned long)KNTWR_PROFILE_PHASE_FIELD(p, phase, samples),
               (unsigned long)KNTWR_PROFILE_PHASE_FIELD(p, phase, wait));
        for (module = 0; module < KNTWR_PROFILE_MODULE_COUNT; ++module)
            sb_fmt(b, "%s\"%s\": %lu", module ? "," : "", k_profile_modules[module],
                   (unsigned long)KNTWR_PROFILE_PHASE_FIELD(p, phase, modules)[module]);
        sb_fmt(b, "}}");
    }
    sb_fmt(b, "]},\n");
}

static void sb_trace(Sb *b, const TickTrace *t)
{
    const kntwr_trace_ring *p;
    double share_scale;
    uint32_t i, j, start;
    if (!t || !t->analyzed) {
        sb_fmt(b, "  \"tick_trace\": null,\n");
        return;
    }
    p = &t->copies[t->current].trace;
    start = (p->head + p->entries - t->count) % p->entries;
    share_scale = t->duration_sum ? 1.0 / (double)t->duration_sum : 0.0;
    sb_fmt(b, "  \"tick_trace\": {\n    \"count\": %lu, \"written\": %lu, \"first_tick\": %lu, \"last_tick\": %lu,\n"
           "    \"duration_us\": {\"p50\": %lu, \"p90\": %lu, \"p99\": %lu, \"max\": %lu},\n"
           "    \"interval_us\": {\"p50\": %lu, \"p90\": %lu, \"p99\": %lu, \"max\": %lu},\n",
           (unsigned long)t->count, (unsigned long)p->written, (unsigned long)t->first_tick, (unsigned long)t->last_tick,
           (unsigned long)t->duration[0], (unsigned long)t->duration[1], (unsigned long)t->duration[2], (unsigned long)t->duration[3],
           (unsigned long)t->interval[0], (unsigned long)t->interval[1], (unsigned long)t->interval[2], (unsigned long)t->interval[3]);
    sb_fmt(b, "    \"sums_us\": {\"duration\": %I64u, \"manager\": %I64u, \"ballistics\": %I64u, \"path\": %I64u, \"remainder\": %I64d},\n"
           "    \"duration_share\": {\"manager\": %.9f, \"ballistics\": %.9f, \"path\": %.9f, \"remainder\": %.9f},\n"
           "    \"over_100ms\": %lu, \"over_150ms\": %lu,\n",
           (unsigned long long)t->duration_sum, (unsigned long long)t->manager_sum,
           (unsigned long long)t->ballistics_sum, (unsigned long long)t->path_sum, (long long)t->remainder_sum,
           t->manager_sum * share_scale, t->ballistics_sum * share_scale,
           t->path_sum * share_scale, t->remainder_sum * share_scale,
           (unsigned long)t->over100, (unsigned long)t->over150);
    sb_fmt(b, "    \"qpc_frequency\": %I64u,\n    \"qpc_semantics\": \"raw QPC; duration_us includes site-34 AI slice; end includes final hold cleanup\",\n"
           "    \"ticks\": [", (unsigned long long)trace_qpc(p->qpc_freq_lo, p->qpc_freq_hi));
    for (i = 0; i < t->count; ++i) {
        const kntwr_trace_entry *e = &p->ring[(start + i) % p->entries];
        sb_fmt(b, "%s\n      {\"tick\": %lu, \"qpc_start\": %I64u, \"qpc_end\": %I64u, \"duration_us\": %lu}",
               i ? "," : "", (unsigned long)e->tick,
               (unsigned long long)trace_qpc(e->qpc_start_lo, e->qpc_start_hi),
               (unsigned long long)trace_qpc(e->qpc_end_lo, e->qpc_end_hi), (unsigned long)e->duration_us);
    }
    sb_fmt(b, "\n    ],\n");
    sb_fmt(b, "    \"trace_abi\": %u,\n    \"timed_ticks\": %lu,\n"
           "    \"site_semantics\": \"inclusive enter-to-return per call; site 2 includes sites 16..25; skipped sites zero\",\n"
           "    \"site_share_basis\": \"all retained tick durations\",\n    \"sites\": [",
           KNTWR_TRACE_ABI, (unsigned long)t->timed_ticks);
    for (i = 0; i < KNTWR_TIMED_SITES; ++i)
        sb_fmt(b, "%s\n      {\"index\": %lu, \"callee_va\": \"0x%06lX\", \"sum_us\": %I64u, \"calls\": %I64u, \"duration_share\": %.9f}",
               i ? "," : "", (unsigned long)i, (unsigned long)k_site_callee_vas[i],
               (unsigned long long)t->site_sum[i], (unsigned long long)t->site_calls[i], t->site_sum[i] * share_scale);
    sb_fmt(b, "\n    ],\n    \"longest_ticks\": [");
    for (i = 0; i < t->top_count; ++i) {
        const kntwr_trace_entry *e = &p->ring[t->top[i]];
        sb_fmt(b, "%s\n      {\"tick\": %lu, \"duration_us\": %lu, \"interval_us\": %lu, "
               "\"manager_us\": %lu, \"ballistics_us\": %lu, \"path_us\": %lu, \"sites\": [",
               i ? "," : "", (unsigned long)e->tick, (unsigned long)e->duration_us, (unsigned long)e->interval_us,
               (unsigned long)e->manager_us, (unsigned long)e->ballistics_us, (unsigned long)e->path_us);
        for (j = 0; j < KNTWR_TIMED_SITES; ++j)
            sb_fmt(b, "%s{\"index\": %lu, \"callee_va\": \"0x%06lX\", \"us\": %lu, \"calls\": %lu}",
                   j ? ", " : "", (unsigned long)j, (unsigned long)k_site_callee_vas[j],
                   (unsigned long)e->site_us[j], (unsigned long)e->site_calls[j]);
        sb_fmt(b, "]}");
    }
    sb_fmt(b, "\n    ],\n    \"periodicity\": {\"duration_threshold\": \"duration_us > 1.5 * p50\", "
           "\"tick_mod_100_bin_width\": 10, \"tick_mod_100\": [");
    for (i = 0; i < 10; ++i) sb_fmt(b, "%s%lu", i ? "," : "", (unsigned long)t->mod100[i]);
    sb_fmt(b, "], \"tick_mod_10\": [");
    for (i = 0; i < 10; ++i) sb_fmt(b, "%s%lu", i ? "," : "", (unsigned long)t->mod10[i]);
    sb_fmt(b, "]}\n  },\n");
}

static void sb_ratio(Sb *b, uint32_t sum, uint32_t denominator)
{
    if (denominator) sb_fmt(b, "%.6f", (double)sum/denominator);
    else sb_fmt(b, "null");
}

static void sb_army_solver(Sb *b, const Run *r)
{
    static const char *const labels[SOLVER_TICK_TABLE] = { KNTWR_ARMY_SOLVER_LABELS };
    static const char *const tick_labels[13] = { KNTWR_ARMY_SOLVER_TICK_LABELS };
    static const char *const solve_labels[16] = { KNTWR_ARMY_SOLVER_SOLVE_LABELS };
    const uint32_t *w = r->last.army_solver_words;
    unsigned i, j, first;
    if (!r->have_status || !w[0]) {
        sb_fmt(b, "  \"army_solver\": null,\n");
        return;
    }
    sb_fmt(b, "  \"army_solver\": {\"mode\": \"%s\", \"words\": {", w[1] == 1u ? "memo" : "forward");
    for (i = 0; i < SOLVER_TICK_TABLE; ++i) sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", labels[i], (unsigned long)w[i]);
    sb_fmt(b, "}, \"ticks\": [");
    for (i = 0, first = 1; i < 16; ++i) {
        const uint32_t *e = w + SOLVER_TICK_TABLE + i * SOLVER_ENTRY_WORDS;
        if (!e[0] && !e[1]) continue;
        sb_fmt(b, "%s{", first ? "" : ", "); first = 0;
        for (j = 0; j < 13; ++j) sb_fmt(b, "%s\"%s\": %lu", j ? ", " : "", tick_labels[j], (unsigned long)e[j]);
        sb_fmt(b, "}");
    }
    sb_fmt(b, "], \"solves\": [");
    for (i = 0, first = 1; i < 16; ++i) {
        const uint32_t *e = w + SOLVER_SOLVE_TABLE + i * SOLVER_SOLVE_WORDS;
        if (!e[0] && !e[1] && !e[2]) continue;
        sb_fmt(b, "%s{", first ? "" : ", "); first = 0;
        for (j = 0; j < 16; ++j) sb_fmt(b, "%s\"%s\": %lu", j ? ", " : "", solve_labels[j], (unsigned long)e[j]);
        sb_fmt(b, "}");
    }
    sb_fmt(b, "], \"raw\": [");
    for (i = 0; i < SOLVER_SOLVE_TABLE + 16 * SOLVER_SOLVE_WORDS; ++i) sb_fmt(b, "%s%lu", i ? "," : "", (unsigned long)w[i]);
    sb_fmt(b, "]},\n");
}
static void sb_arena(Sb *b, const Run *r)
{
    const uint32_t *w = r->last.arena_words, *v = r->last.visual_words;
    unsigned i;
    if (!r->have_status) {
        sb_fmt(b, "  \"arena\": null,\n");
        return;
    }
    sb_fmt(b, "  \"arena\": {\"pose_group_peak\": %lu, \"request_bytes_peak\": %lu, \"jumbo_allocations\": %lu, \"words\": {",
           (unsigned long)v[KNTWR_POSE_GROUP_PEAK], (unsigned long)v[KNTWR_POSE_REQUEST_PEAK],
           (unsigned long)v[KNTWR_POSE_JUMBO_ALLOCS]);
    for (i = 0; i < KNTWR_ARENA_WORDS; ++i) sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_arena_metrics[i], (unsigned long)w[i]);
    sb_fmt(b, "}, \"raw\": [");
    for (i = 0; i < KNTWR_ARENA_WORDS; ++i) sb_fmt(b, "%s%lu", i ? "," : "", (unsigned long)w[i]);
    sb_fmt(b, "]},\n");
}
static void sb_overlay(Sb *b, const Run *r)
{
    const uint32_t *w = r->have_overlay ? r->overlay_words : r->last.overlay_words;
    unsigned i;
    if (!w[0]) {
        sb_fmt(b, "  \"overlay\": null,\n");
        return;
    }
    sb_fmt(b, "  \"overlay\": {\"note\": \"report-only; unloading an overlay DLL that has hooked Present is unsafe\", \"words\": {");
    for (i = 0; i < KNTWR_OVERLAY_WORDS; ++i) sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_overlay_metrics[i], (unsigned long)w[i]);
    sb_fmt(b, "}, \"modules\": [");
    for (i = 0; i < r->overlay_mod_count; ++i) {
        const struct OverlayMod *m = &r->overlay_mods[i];
        sb_fmt(b, "%s{\"name\": ", i ? ", " : "");
        sb_wstr(b, m->name);
        sb_fmt(b, ", \"kind\": \"%s\", \"base\": \"0x%08lX\", \"size\": %lu, \"splits_low_hole\": %s}",
               m->is_nv_umd ? "nv_umd" : "foreign_hook", (unsigned long)m->base, (unsigned long)m->size,
               m->splits_low_hole ? "true" : "false");
    }
    sb_fmt(b, "], \"raw\": [");
    for (i = 0; i < KNTWR_OVERLAY_WORDS; ++i) sb_fmt(b, "%s%lu", i ? "," : "", (unsigned long)w[i]);
    sb_fmt(b, "]},\n");
}
static void sb_mounted_officer(Sb *b, const Run *r)
{
    const uint32_t *w = r->last.mounted_officer_words;
    unsigned i;
    sb_fmt(b, "  \"mounted_officer\": {\"have_status\": %s, \"words\": {", r->have_status ? "true" : "false");
    for (i = 0; i < KNTWR_MOUNTED_OFFICER_WORDS; ++i) sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_mounted_officer_metrics[i], (unsigned long)w[i]);
    sb_fmt(b, "}, \"raw\": [");
    for (i = 0; i < KNTWR_MOUNTED_OFFICER_WORDS; ++i) sb_fmt(b, "%s%lu", i ? "," : "", (unsigned long)w[i]);
    sb_fmt(b, "]},\n");
}
/* Clip picker crash guard (always on): the counters of the entry redirect at 0xE5F760. */
static void sb_anim_guard(Sb *b, const Run *r)
{
    static const char *const names[KNTWR_ANIM_GUARD_WORDS] = { KNTWR_ANIM_GUARD_LABELS };
    unsigned i;
    if (!r->have_status) {
        sb_fmt(b, "  \"anim_guard\": null,\n");
        return;
    }
    sb_fmt(b, "  \"anim_guard\": {");
    for (i = 0; i < KNTWR_ANIM_GUARD_WORDS; ++i) sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", names[i], (unsigned long)r->last.anim_guard_words[i]);
    sb_fmt(b, "},\n");
}
/* drag-ladder (src/formation/kntwr_drag_ladder_hook.h): the hook counters. installed is sticky applied-this-run (1 after a successful Install until ResetRow), not live hook presence. */
static void sb_drag_ladder(Sb *b, const Run *r)
{
    static const char *const names[KNTWR_DRAG_LADDER_WORDS] = { KNTWR_DRAG_LADDER_LABELS };
    unsigned i;
    sb_fmt(b, "  \"drag_ladder\": {\"have_status\": %s, \"words\": {", r->have_status ? "true" : "false");
    for (i = 0; i < KNTWR_DRAG_LADDER_WORDS; ++i) sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", names[i], (unsigned long)r->last.drag_ladder_words[i]);
    sb_fmt(b, "}},\n");
}
/* wounded (src/animation/kntwr_wounded_hook.h): the hook counters. installed is sticky applied-this-run (1 after a successful Install until ResetRow), not live hook presence. */
static void sb_wounded(Sb *b, const Run *r)
{
    static const char *const names[KNTWR_WOUNDED_WORDS] = { KNTWR_WOUNDED_LABELS };
    unsigned i;
    sb_fmt(b, "  \"wounded\": {\"have_status\": %s, \"pct\": %lu, \"words\": {", r->have_status ? "true" : "false",
           (unsigned long)((r->cfg.gameplay_flags & KNTWR_WOUNDED_PCT_MASK) >> KNTWR_WOUNDED_PCT_SHIFT));
    for (i = 0; i < KNTWR_WOUNDED_WORDS; ++i) sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", names[i], (unsigned long)r->last.wounded_words[i]);
    sb_fmt(b, "}},\n");
}
static void sb_render_diagnostics(Sb *b, const Run *r)
{
#define KNTWR_RENDER_NAME(name) #name,
    static const char *const header[] = { KNTWR_RENDER_FIELDS(KNTWR_RENDER_NAME) };
    static const char *const row[] = { KNTWR_RENDER_ROW_FIELDS(KNTWR_RENDER_NAME) };
#undef KNTWR_RENDER_NAME
    static const char *const classes[] = { KNTWR_RENDER_CLASSES };
    static const char *const modes[] = { KNTWR_RENDER_MODES };
    const uint32_t *w = r->last.render_diagnostic_words;
    size_t i, c, m;
    if (!r->opt.render_diagnostics) return;
    sb_fmt(b, "  \"render_diagnostics\": {\"have_status\": %s", r->have_status ? "true" : "false");
    for (i = 0; i < _countof(header); ++i)
        sb_fmt(b, ", \"%s\": %lu", header[i], (unsigned long)*w++);
    for (c = 0; c < _countof(classes); ++c) {
        sb_fmt(b, ", \"%s\": {", classes[c]);
        for (m = 0; m < _countof(modes); ++m) {
            sb_fmt(b, "%s\"%s\": {", m ? ", " : "", modes[m]);
            for (i = 0; i < _countof(row); ++i)
                sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", row[i], (unsigned long)*w++);
            sb_fmt(b, "}");
        }
        sb_fmt(b, "}");
    }
    sb_fmt(b, "},\n");
}

static void sb_pool_tail(Sb *b, const Run *r)
{
    const uint32_t *w = r->last.pool_tail_words;
    sb_fmt(b, "  \"pool_tail\": {\"rows\":[");
    for (uint32_t i = 0; i < w[0] && i < KNTWR_POOL_TAIL_ROWS; ++i) {
        const uint32_t *d = w + 1 + i*KNTWR_POOL_TAIL_STRIDE;
        char name[9] = {0};
        memcpy(name, d+2, 8);
        sb_fmt(b, "%s{\"callback\":\"%s\",\"rva\":%u,\"tick\":%u,\"wall_us\":%u,\"chunks\":%u,\"lanes\":%u,"
               "\"owner_thread\":%u,\"owner_enter_us\":%u,\"owner_leave_us\":%u,\"owner_chunks\":%u,\"owner_cycles\":%llu,\"owner_work_cycles\":%llu,"
               "\"last_lane\":%u,\"last_thread\":%u,\"last_enter_us\":%u,\"last_leave_us\":%u,\"last_chunks\":%u,\"last_cycles\":%llu,\"last_chunk\":",
               i ? "," : "", name, d[1],d[4],d[0],d[5],d[6],d[7],d[8],d[9],d[10],status_u64(d+11),status_u64(d+13),
               d[15],d[16],d[17],d[18],d[19],status_u64(d+20));
        if (d[22]) sb_fmt(b,"{\"index\":%u,\"start_us\":%u,\"finish_us\":%u,\"cycles\":%llu}}",d[22]-1,d[23],d[24],status_u64(d+25));
        else sb_fmt(b,"null}");
    }
    sb_fmt(b,"]},\n");
}
static void sb_pool_busy(Sb *b, const Run *r)
{
    const uint32_t *w = r->last.pool_busy_words;
    sb_fmt(b, "  \"pool_busy\": {\"busy_fallbacks\": %u, \"inline_chunks\": %u, \"inline_us\": %u, "
              "\"uses\": %u, \"fallbacks\": %u, \"strict_refusals\": %u, \"overflow\": %u, \"rows\": [",
           w[0], w[1], w[2], w[3], w[4], w[5], w[6]);
    for (unsigned i = 0; i < w[7] && i < KNTWR_POOL_BUSY_ROWS; ++i) {
        const uint32_t *p = w + 8 + i*KNTWR_POOL_BUSY_STRIDE;
        sb_fmt(b, "%s{\"caller\": \"%.8s\", \"caller_rva\": %u, \"last_caller_thread\": %u, \"caller_is_tick\": %s, "
                  "\"holder\": \"%.8s\", \"holder_rva\": %u, \"holder_thread\": %u, \"holder_is_tick\": %s, \"same_thread\": %s, "
                  "\"busy_fallbacks\": %u, \"inline_chunks\": %u, \"inline_us\": %u, \"uses\": %u, \"suffix_chunks\": %u, "
                  "\"strict_refusals\": %u, \"max_inline_us\": %u}",
               i ? "," : "", (const char *)(p+1), p[0], p[7], p[8]&1 ? "true" : "false",
               (const char *)(p+4), p[3], p[6], p[8]&2 ? "true" : "false", p[8]&4 ? "true" : "false",
               p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
    }
    sb_fmt(b, "]},\n");
}
static void sb_u32_array(Sb *b, const char *name, const uint32_t *w, unsigned n)
{
    unsigned i;
    sb_fmt(b, "\"%s\": [", name);
    for (i = 0; i < n; ++i) sb_fmt(b, "%s%lu", i ? "," : "", (unsigned long)w[i]);
    sb_fmt(b, "]");
}
static const char *const loco_phase[] = {
    "none", "kernel", "relinks", "grid_capture", "grid_build", "grid_verify", "stores",
    "sampling", "prepare", "join", "fold", "walk", "owner_relinks", "closed", "opaque",
    "registry", "plan", "publish", "cleanup"
};
static const char *loco_phase_name(unsigned id) { return id < _countof(loco_phase) ? loco_phase[id] : "unknown"; }
static void sb_loco_gap(Sb *b, const uint32_t *p)
{
    static const char *const kind[] = {"phase", "to_first_claim", "chunk", "between_claims", "dispatch_return", "no_owner_claim"};
    const char *boundary = "none";
    if (p[1] == 4 || p[1] == 5) boundary = "pool return: possible WaitForSingleObject(done)";
    else if (p[1] == 1) boundary = "pool post: SetEvent";
    else if (p[0] == 2 || p[0] == 12) boundary = "native grid unlink/insert";
    else if (p[0] == 7) boundary = "GetThreadTimes, GetProcessMemoryInfo";
    else if (p[0] == 13) boundary = "closed replay: native relink, child 0x80BAC0";
    else if (p[0] == 14) boundary = "opaque movement callback, list rescan";
    else if (p[0] == 18) boundary = "rescan free, publication, grid_window";
    sb_fmt(b, "{\"phase\": \"%s\", \"interval\": \"%s\", \"chunk\": %d, \"wall_us\": %u, \"cycles\": %llu, \"call_boundary\": \"%s\"}",
        loco_phase_name(p[0]), p[1] < _countof(kind) ? kind[p[1]] : "unknown", (int)p[2], p[3], status_u64(p+4), boundary);
}
static void sb_loco_worst(Sb *b, const uint32_t *p)
{
    sb_fmt(b, ", \"worst_stages\": [");
    for (unsigned i = 0; i < 16 && p[0]; ++i, p += 72) {
        sb_fmt(b, "%s{\"stage\": %u, \"wall_us\": %u, \"tick_cycles\": %llu, \"thread\": %u, \"participants\": %u, "
                  "\"chunks\": %u, \"owner_chunks\": %u, \"records\": %u, \"closed\": %u, \"child_relocations\": %u, "
                  "\"opaque\": %u, \"unwinds\": %u, \"full_grids\": %u, \"clamps\": %u, \"relinks\": %u, "
                  "\"sticky\": %u, \"computed\": %u, \"phases\": {", i ? "," : "", p[0], p[1], status_u64(p+2),
               p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15], p[16], p[17]);
        for (unsigned j = 1; j < _countof(loco_phase); ++j) {
            const uint32_t *v = p+18+3*(j-1);
            sb_fmt(b, "%s\"%s\": {\"wall_us\": %u, \"tick_cycles\": %llu}", j > 1 ? "," : "", loco_phase[j], v[0], status_u64(v+1));
        }
        sb_fmt(b, "}}");
    }
    sb_fmt(b, "]");
}
static void sb_loco_clocks(Sb *b, const uint32_t *p)
{
    sb_fmt(b, ", \"clocks\": {\"samples\": %u, \"read_failures\": %u, \"dispatches\": %u, \"process_priority_class\": %u, "
              "\"stage_wall_us\": %u, \"tick_cycles\": %llu, \"bins_upper_exclusive_us\": [1000,5000,20000,50000,null]",
           p[0], p[1], p[2], p[3], p[4], status_u64(p+5));
    static const char *const hist[] = {"stage_gap", "max_worker_first_claim", "owner_tail_upper_bound"};
    for (unsigned j = 0; j < 3; ++j) {
        const uint32_t *v = p+7+5*j;
        sb_fmt(b, ", \"%s\": [%u,%u,%u,%u,%u]", hist[j], v[0], v[1], v[2], v[3], v[4]);
    }
    sb_fmt(b, ", \"worst_stage\": {\"stage\": %u, \"wall_us\": %u, \"tick_cycles\": %llu, \"thread\": %u, "
              "\"priority\": %d, \"boost_disabled\": %d, \"gap\": ", p[22], p[23], status_u64(p+24), p[26], (int)p[27], (int)p[28]);
    sb_loco_gap(b, p+29);
    sb_fmt(b, "}, \"worst_dispatch\": {\"stage\": %u, \"phase\": \"%s\", \"post_us\": %u, \"wall_us\": %u, \"tick_cycles\": %llu, "
              "\"owner_thread\": %u, \"claimants\": %u, \"max_worker_first_claim_us\": %u, \"owner_tail_upper_bound_us\": %u, \"owner_gap\": ",
           p[35], loco_phase_name(p[36]), p[37], p[38], status_u64(p+39), p[41], p[42], p[43], p[44]);
    sb_loco_gap(b, p+45);
    sb_fmt(b, ", \"last_lane\": {\"thread\": %u, \"first_us\": %u, \"finish_us\": %u, \"cycles\": %llu, \"gap\": ",
           p[51], p[52], p[53], status_u64(p+54));
    sb_loco_gap(b, p+56);
    sb_fmt(b, "}, \"lanes\": [");
    for (unsigned j = 0; j < p[42] && j < 32; ++j) {
        const uint32_t *v = p+62+5*j;
        sb_fmt(b, "%s{\"thread\": %u, \"priority\": %d, \"boost_disabled\": %d, \"first_us\": %u, \"finish_us\": %u}",
               j ? "," : "", v[0], (int)v[1], (int)v[2], v[3], v[4]);
    }
    sb_fmt(b, "]}, \"by_dispatch\": {");
    for (unsigned j = 0; j < 6; ++j) {
        const uint32_t *v = p+222+7*j;
        sb_fmt(b, "%s\"%s\": {\"count\": %u, \"wall_us\": %u, \"tick_cycles\": %llu, \"max_us\": %u, \"cycles_at_max\": %llu}",
               j ? "," : "", loco_phase[j+1], v[0], v[1], status_u64(v+2), v[4], status_u64(v+5));
    }
    sb_fmt(b, "}, \"stage_gap_ge_20ms\": {");
    for (unsigned j = 0; j < _countof(loco_phase); ++j)
        sb_fmt(b, "%s\"%s\": %u", j ? "," : "", loco_phase[j], p[264+j]);
    sb_fmt(b, "}}");
}
static void sb_loco(Sb *b, const Run *r)
{
    unsigned i;
    if (!(r->opt.mask & KNTWR_LOCO) || !r->have_status) {
        sb_fmt(b, "  \"loco\": null,\n");
        return;
    }
    sb_fmt(b, "  \"loco\": {\"semantics\": \"Stages A/B/C timed site 13 (0x531AF0 loop): "
           "grid mode publishes owned grid v2 at stage end; combined COLLIDE borrows that view without audit or rebuild; closed direct-selector A1==0 movement runs on private worker state; "
           "native publication and collision callbacks remain owner-only with Phase B frozen input semantics; combined collision requires clone, parallel, owned services and grid; private precommit faults replay originals at their ordinals, never postcommit retry; "
           "serial MOVE enforces Class/Lifetime/Parked/Pending/Environment only (mask 0x233), not worker admission; "
           "counts cumulative modulo 2^32 since activation; us sums are wall time inside the stage\", \"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_metrics[i], (unsigned long)r->last.loco_words[i]);
    sb_fmt(b, "}, \"derived\": {\"admitted_fraction\": ");
    sb_ratio(b, r->last.loco_words[3], r->last.loco_words[2]);
    sb_fmt(b, ", \"entities\": %lu, \"stage_calls\": %lu}",
           (unsigned long)r->last.loco_words[2], (unsigned long)r->last.loco_words[1]);
    sb_fmt(b, ", \"grid\": {\"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_GRID_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_grid_metrics[i], (unsigned long)r->last.loco_grid_words[i]);
    sb_fmt(b, "}}, \"grid_v2\": {\"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_GRID_V2_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_grid_v2_metrics[i], (unsigned long)r->last.loco_grid_v2_words[i]);
    sb_fmt(b, "}}, \"grid_build\": {\"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_GRID_BUILD_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_grid_build_metrics[i], (unsigned long)r->last.loco_grid_build_words[i]);
    sb_fmt(b, "}}");
    sb_fmt(b, ", \"class_wrapper\": {\"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_CW_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_cw_metrics[i], (unsigned long)r->last.loco_cw_words[i]);
    sb_fmt(b, "}}");
    sb_fmt(b, ", \"parallel\": {\"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_PARALLEL_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_parallel_metrics[i], (unsigned long)r->last.loco_parallel_words[i]);
    sb_fmt(b, "}, \"derived\": {\"worker_fraction_of_active\": ");
    sb_ratio(b, r->last.loco_parallel_words[3], r->last.loco_words[2]);
    sb_fmt(b, ", \"worker_fraction_of_admitted\": ");
    sb_ratio(b, r->last.loco_parallel_words[3], r->last.loco_words[3]);
    sb_fmt(b, ", \"inclusive_gate_mean_us\": ");
    sb_ratio(b, r->last.loco_words[23], r->last.loco_words[1]);
    sb_fmt(b, ", \"inclusive_gate_vs_12ms\": ");
    if (r->last.loco_words[1]) sb_fmt(b, "%.9f", (double)r->last.loco_words[23]/r->last.loco_words[1]/12000.0);
    else sb_fmt(b, "null");
    sb_fmt(b, "}}, \"owned\": {\"semantics\": \"kernel time includes fused stores; store dispatch time covers separate passes only; grid pairs count closed commits only\", \"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_OWNED_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_owned_metrics[i], (unsigned long)r->last.loco_owned_words[i]);
    sb_fmt(b, "}, \"detail\": {\"quiet_enabled\": %lu, \"metrics\": {", (unsigned long)r->last.loco_owned_detail_words[1]);
    for (i = 0; i < KNTWR_LOCO_OWNED_DETAIL_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_owned_detail_metrics[i], (unsigned long)r->last.loco_owned_detail_words[i]);
    {
        const uint32_t *s = r->last.loco_store_words;
        sb_fmt(b, "}}, \"worker_stores\": {\"worker_stored_records\": %u, \"tick_thread_commits\": %u, "
                  "\"grid_relinks_performed\": %u, \"grid_relinks_skipped\": %u, \"dispatch_us\": %u, \"tick_pass_us\": %u, "
                  "\"dispatch_us_per_stage\": ",
               s[0], s[1], s[2], s[3], s[4], s[5]);
        sb_ratio(b, s[4], r->last.loco_words[1]);
        sb_fmt(b, ", \"tick_pass_us_per_stage\": ");
        sb_ratio(b, s[5], r->last.loco_words[1]);
    }
    {
        const uint32_t *f = r->last.loco_fusion_words;
        const uint32_t *q = r->last.loco_repeat_words;
        sb_fmt(b, "}, \"fusion\": {\"stored\": %u, \"fallbacks\": %u, \"restored\": %u, "
                  "\"relocating_parents\": %u, \"early_children\": %u, \"tick_commits\": {"
                  "\"guarded\": %u, \"duplicate\": %u, \"relocating\": %u, \"child\": %u, \"other\": %u}",
               f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9]);
        sb_fmt(b, ", \"pool_us\": %u, \"barrier_us\": %u, \"join_us\": %u, \"fold_us\": %u, \"participant_cpu_us\": %u",
               q[3], q[4], q[5], q[6], q[7]);
        sb_fmt(b, "}, \"narrow_stores\": {\"uses\": %u, \"fallbacks\": %u",
               q[8], q[9]);
        sb_fmt(b, "}, \"ordinal_map\": {\"uses\": %u, \"fallbacks\": %u",
               r->last.loco_grid_map_words[0], r->last.loco_grid_map_words[1]);
        const uint32_t *tail = r->last.loco_tail_words;
        sb_fmt(b, ", \"identity\": %u}, \"batch_heads\": {\"uses\": %u, \"fallbacks\": %u, \"changed\": %u",
               tail[0],  tail[5], tail[6], tail[7]);
        const uint32_t *stalls = r->last.loco_stall_words;
        sb_fmt(b, "}, \"batch_tiles\": {\"uses\": %u, \"fallbacks\": %u, \"crossings\": %u",
               stalls[0], stalls[1], stalls[2]);
        const uint32_t *steady = r->last.loco_steady_words;
        sb_fmt(b, "}, \"empty_geometry\": {\"uses\": %u, \"fallbacks\": %u, \"sweeps\": %u, \"resolves\": %u, \"environments\": %u",
               steady[0]+steady[1]+steady[2], steady[3], steady[0], steady[1], steady[2]);
        sb_fmt(b, "}, \"compact_walk\": {\"uses\": %u, \"fallbacks\": %u, \"skipped_committed\": %u, \"rescans\": %u, \"wide_rows\": %u",
               steady[4], steady[5], steady[6], steady[7], steady[8]);
        const uint32_t *ground = r->last.loco_ground_words;
        sb_fmt(b, "}, \"ground_step\": {\"uses\": %u, \"fallbacks\": %u, \"moving\": %u, \"stationary\": %u, \"reused_rects\": %u, \"recomputed_rects\": %u",
               ground[0]+ground[1], ground[2], ground[0], ground[1], ground[3], ground[4]);
        const uint32_t *motion = r->last.loco_motion_words;
        sb_fmt(b, "}, \"steady_move\": {\"uses\": %u, \"fallbacks\": %u, \"retained_rows\": %u, \"checked_rows\": %u",
               motion[0], motion[1], motion[2], motion[3]);
        const uint32_t *stream = r->last.loco_stream_words;
        sb_fmt(b, "}, \"stream_move\": {\"uses\":%u,\"fallbacks\":%u,\"discarded_slots\":%u,\"recovered_stages\":%u,"
                  "\"groups\":{\"uses\":%u,\"relinks\":%u,\"children\":%u,\"fallbacks\":%u,\"not_packed\":%u,\"capacity\":%u,\"parent\":%u,"
                  "\"owner_list\":%u,\"grid\":%u,\"nodes\":%u,\"bounds\":%u}",
               stream[0],stream[1],stream[2],stream[3],stream[4],stream[5],stream[6],
               stream[7]+stream[8]+stream[9]+stream[10]+stream[11]+stream[12]+stream[13],
               stream[7],stream[8],stream[9],stream[10],stream[11],stream[12],stream[13]);
        sb_fmt(b, "}, \"stalls\": {\"samples\": %u, \"fault_read_failures\": %u, \"slow_tick_cpu_us\": %u, "
                  "\"slow_process_faults\": %u, \"slow_grown_lanes\": %u, \"slow_overlapping_stages\": %u, \"worst\": {",
               stalls[3], stalls[4], stalls[5], stalls[6], stalls[7], stalls[8]);
        static const char *peak_names[] = {
            "stage", "wall_us", "tick_cpu_us", "pool_us", "owner_us", "owner_cpu_us",
            "owner_thread", "owner_chunks", "owner_max_chunk_us", "longest_chunk_us", "chunk_thread", "chunk_index",
            "chunks", "participants", "participant_cpu_us", "overlapping_lanes_10ms", "grown_lanes", "process_faults", "faults_valid",
            "grid_capture_us", "sticky", "unwinds", "max_unwind_us", "owner_after_last_worker_us"
        };
        for (unsigned j = 0; j < _countof(peak_names); ++j)
            sb_fmt(b, "%s\"%s\": %u", j ? ", " : "", peak_names[j], stalls[9+j]);
        sb_fmt(b, "}, \"worst_grid_capture\": {\"stage\": %u, \"capture_us\": %u, \"full_builds\": %u, "
                  "\"stage_process_faults\": %u, \"faults_valid\": %u, \"stage_tick_cpu_us\": %u}",
               stalls[33], stalls[34], stalls[35], stalls[36], stalls[37], stalls[38]);
        if (attribution_enabled(r)) {
            sb_loco_clocks(b, r->last.loco_clock_words);
            sb_loco_worst(b, r->last.loco_worst_words);
        }
        sb_fmt(b, "}, \"tail\": {\"slow_clamps\": %u, \"slow_opaque\": %u, \"slow_full_grids\": %u, \"slow_participant_cpu_us\": %u, \"phases\": {",
               tail[1], tail[2], tail[3], tail[4]);
        static const char *phases[] = {
            "stage", "capture", "kernel", "pool", "barrier", "join",
            "fold", "owner", "owner_idle", "stores", "replay", "walk",
            "relinks", "worker_relinks", "owner_relinks", "closed", "opaque", "mixed",
            "grid", "registry", "grid_capture", "plan", "build", "verify",
            "other"
        };
        for (unsigned j = 0; j < _countof(phases); ++j) {
            const uint32_t *row = tail + 8 + 3*j;
            sb_fmt(b, "%s\"%s\": {\"max_us\": %u, \"over_20ms\": %u, \"slow_stage_us\": %u}",
                   j ? ", " : "", phases[j], row[0], row[1], row[2]);
        }
        sb_fmt(b, "}");
        sb_fmt(b, "}, \"lanes\": {\"owner_us\": %u, \"idle_us\": %u, \"owner_idle_us\": %u, "
                  "\"min_chunks_sum\": %u, \"max_chunks_sum\": %u, \"capacity_us\": %u",
               q[14], q[15], q[16], q[17], q[18], q[19]);
    }
    {
        static const char *parts[] = {"walk", "relinks", "closed", "opaque", "stage", "other", "worker_relinks", "owner_relinks", "mixed"};
        const uint32_t *s = r->last.loco_tick_pass_words;
        sb_fmt(b, "}, \"tick_pass\": {\"parked_direct\": %u, \"parked_wrap\": %u, "
                  "\"semantics\": \"wall us; relinks = worker + owner for stored fields; closed includes its grid and children; mixed covers original-order replay; other excludes capture, kernel, stores, replay and grid build\"",
               s[18], s[19]);
        for (i = 0; i < _countof(parts); ++i)
            sb_fmt(b, ", \"%s\": {\"records\": %u, \"us\": %u}", parts[i], s[2*i], s[2*i+1]);
    }
    sb_fmt(b, "}, \"phase\": {\"semantics\": \"split replay moves closed records before owner fallbacks; validation_refusals counts failed guards\", \"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_OWNED_PHASE_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_owned_phase_metrics[i], (unsigned long)r->last.loco_owned_phase_words[i]);
    sb_fmt(b, "}, \"derived\": {\"dispatches_per_stage\": ");
    sb_ratio(b, r->last.loco_owned_phase_words[1], r->last.loco_words[1]);
    sb_fmt(b, ", \"chunks_per_dispatch\": ");
    sb_ratio(b, r->last.loco_owned_phase_words[2], r->last.loco_owned_phase_words[1]);
    sb_fmt(b, ", \"mean_chunk_us\": ");
    sb_ratio(b, r->last.loco_owned_phase_words[24], r->last.loco_owned_phase_words[2]);
    sb_fmt(b, ", \"list_entities_per_stage\": ");
    sb_ratio(b, r->last.loco_owned_phase_words[3], r->last.loco_words[1]);
    sb_fmt(b, "}}, \"load\": {\"semantics\": \"activation-only scene/catalog/participants/prefaulted arena; no tick-time preparation or growth; fusion.pool_us through last pump + barrier_us + join_us = fused dispatch; fold_us in tick_pass.other; participant_cpu_us includes owner\", \"metrics\": {");
    for (i = 0; i < KNTWR_LOCO_OWNED_LOAD_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_loco_owned_load_metrics[i], (unsigned long)r->last.loco_owned_load_words[i]);
    sb_fmt(b, "}}, \"active_worker_fraction\": ");
    if (r->last.loco_owned_words[31])
        sb_fmt(b, "%.9f", ((double)r->last.loco_owned_words[2] + r->last.loco_owned_words[3]) / r->last.loco_owned_words[31]);
    else sb_fmt(b, "null");
    sb_fmt(b, "}");
    sb_fmt(b, "},\n");
}

static void sb_capacity(Sb *b, const Run *r)
{
    static const char *const names[KNTWR_CAPACITY_WORDS] = { KNTWR_CAPACITY_LABELS };
    const uint32_t *c = r->last.collision_words;
    unsigned i;
    if (!r->have_status) { sb_fmt(b, "  \"capacity_guards\": null,\n"); return; }
    sb_fmt(b, "  \"capacity_guards\": {\"count_domain\": \"collision registry records, not men or total gameplay entities\", "
        "\"next_serial_domain\": \"max assigned creation serial + 1\", "
        "\"guard_active_bits\": \"bit0 guarded manager stage, bit1 all five model lifecycle slots, bit2 full-32-bit native-chain audit (outer PROFILE retained), bit3 immutable large-battle schema\", "
        "\"identity_mode\": \"%s\", \"words\": {",
        (r->last.capacity_words[KNTWR_CAP_GUARD_ACTIVE_BITS]&4u) ? "full32_native_chain_audit" : "legacy_low_domain");
    for (i = 0; i < KNTWR_CAPACITY_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", names[i], (unsigned long)r->last.capacity_words[i]);
    sb_fmt(b, "}, \"guarded_rebuild_attempts\": %lu, \"avoid_allocations\": %lu, \"avoid_frees\": %lu, "
        "\"serial_refusals\": %lu, \"active_bitmap_bytes\": %lu},\n",
        (unsigned long)c[27], (unsigned long)c[28], (unsigned long)c[29], (unsigned long)c[30], (unsigned long)c[31]);
}

static void sb_collide(Sb *b, const Run *r)
{
    unsigned i;
    if (!(r->opt.mask & KNTWR_COLLIDE) || !r->have_status) {
        sb_fmt(b, "  \"collide\": null,\n");
        return;
    }
    sb_fmt(b, "  \"collide\": {\"phase\": \"B\", "
           "\"semantics\": \"counters cumulative modulo 2^32 since activation; stage calls include fallbacks; "
           "fallback_ticks counts whole-stage refusals/faults or fault-marked owner-continuation stages; "
           "node_fallbacks and native_queries count active unsupported original per-record queries; "
           "unsupported_cells counts marked cells per stage; cells counts occupied CSR cells; "
           "owner_continuations (word 30) replaces Phase A suffix_fallbacks without changing its offset; "
           "records counts every worklist entry; eligible_queries (word 31) counts entry-snapshot "
           "R+30 nonzero and (flags & 3) nonzero before native/solver choice; "
           "solver_ticks counts completed replacement stages, including mixed or all-native record-local work; "
           "pairs, contacts and callbacks exclude native query internals; inspect native_queries, not just "
           "solver_ticks, when judging solver usage or speedup; "
           "maxima, last exception and diagnostic fields are not totals or per-tick averages; "
           "diagnostics describe the latest attempt, reset before owned-to-audit and runtime stage retries; "
           "reason 0 means none; reasons 1..14 are its first offending node snapshot: record is the query slot, "
           "cell 4294967295 is unmappable, chain context is the first known record in the cell, "
           "and vtable comes from that known record rather than an unchecked foreign owner; "
           "reason >=256 is the final prewrite refusal (CapacityIssue; 256 is non-capacity): "
           "record=query slot or 4294967295, node=observed attempted count, type=inclusive bound, "
           "vtable=site detail index or 4294967295, owner=Phase, payload=RefusalFlag bits, "
           "id=failure Word, cell=attempted SourceKind, expected_record=this attempt's first NodeIssue; ");
    sb_fmt(b, "private reduction starts from existing accumulators, outgoing-first then incoming packet-index order; "
           "deterministic, not bit-identical to native float order; rebuilt worklist is published before callbacks; "
           "callback geometry/eligibility mutations do not reselect this stage's solver packets or replan BFS; "
           "fully supported stages run ordered redistribution with conditional sequential MAX over private labels, "
           "then one parallel store pass commits numeric sums, dirty velocities and labels, and processed bytes; "
           "the callback pass includes worker validation and tracker appends, with shared and opaque effects in contact order; "
           "effects.uses and fallbacks partition contacts by log admission; serial_contacts counts direct owner callbacks "
           "or replays, not ordered log drains or tracker buckets. Contact kinds are exclusive, tracker_only includes empty "
           "LAND effects, and different_team includes both logged and owner contacts. Fused caches are timed in gather_us, "
           "not owned_cache_us; unfused_gathers includes native audits; "
           "pipeline.dispatch_us plus between_us equals stage_us. barrier_us is the owner tail from its last inline "
           "chunk until join (whole dispatch if no inline chunk), nested in dispatch_us. validation_us and drain_us "
           "are inside callback_us; drain_us includes binding, tracker dispatch and ordered owner publication. "
           "worker_tracker_rows includes inline claims, owner_tracker_rows includes empty and faulted log rows; "
           "mixed stages with unsupported records parallel-commit numeric sums before the original-interleaved owner replay and keep owner per-record native-query/processed progression with "
           "interleaved redistribution/callbacks because native queries read +0x40; "
           "postcommit callback faults finish precomputed owner work without replaying solver numerics, "
           "then use sticky original-stage fallback next tick; ");
    sb_fmt(b, "CSR/incidence grouping uses a bounded-key direct-address cell-to-dense-id hash (only previous occupied keys cleared), "
           "a compact per-lane histogram slab with one prefix and a stable incoming scatter (no two-pass radix, no full-grid pass); "
           "the native chain audit is a parallel read-only pass over disjoint cells inside the active epoch with AI joined, "
           "supplies the native-order CSR scatter and fills cell-local x/z/radius/team/flags, and a per-chunk SEH fault is a "
           "whole-stage fallback before any game write; commit stores run on workers only after all read-only preparation, "
           "and a store fault propagates with no rollback or restart; "
           "unshaped circle pairs bypass original 0x81A670 with the exact same radius threshold, and shaped_pairs counts "
           "only leaf calls with at least one nonnull shape pointer; ");
    sb_fmt(b, "wall timers are QPC; audit_us is nested in bin_us, and store_us, redistribute_us, callback_us and reduction_us "
           "are nested in apply_us; plan_dispatch_us includes overlap_redistribute_us, so subtract that overlap once "
           "when combining redistribution and dispatch. deferred_us is outside dispatch, inside apply_us. Mixed "
           "solver pair calls are timed individually and native query internals stay in the apply remainder; "
           "*_thread_us are GetThreadTimes user+kernel CPU aggregated over owner and workers, not summed elapsed QPC; "
           "they may exceed wall time, have coarse resolution, are meaningful only as totals over many solver ticks, "
           "and are incomplete when thread_clock_failures is nonzero; "
           "derived values divide by solver_ticks, not stage_calls; ");
    sb_fmt(b, "primary and secondary registries supply destinations, but only worklist records query; "
           "reason 10 means owner absent from known registries, not a stale expected_record mapping; "
           "numerical and ordering tolerance is defined by the differential oracle\", \"metrics\": {");
    for (i = 0; i < KNTWR_COLLIDE_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_collide_metrics[i], (unsigned long)r->last.collide_words[i]);
    sb_fmt(b, "}, \"source\": {");
    for (i = 0; i < KNTWR_COLLIDE_SOURCE_WORDS; ++i)
        sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", k_collide_source_metrics[i], (unsigned long)r->last.collide_source_words[i]);
    {
        static const char *const phases[KNTWR_COLLIDE_PHASE_WORDS] = {
            "registry_us", "owned_cache_us", "rank_us", "plan_dispatch_us", "overlap_redistribute_us", "deferred_us",
            "dense_stages", "dense_contacts", "validation_batches", "validation_rows", "validation_refusals",
            "tracker_batches", "tracker_ops", "remainders", "deferred_rows"
        };
        sb_fmt(b, "}, \"phases\": {");
        for (i = 0; i < KNTWR_COLLIDE_PHASE_WORDS; ++i)
            sb_fmt(b, "%s\"%s\": %lu", i ? "," : "", phases[i], (unsigned long)r->last.collide_phase_words[i]);
        static const char *const effects[KNTWR_COLLIDE_EFFECT_WORDS] = {
            "uses", "fallbacks", "serial_contacts", "tracker_only", "soldier_writes", "avoidance",
            "different_team", "opaque", "unsupported", "unplanned", "runs", "fused_gathers", "unfused_gathers"
        };
        sb_fmt(b, "}, \"effects\": {");
        for (i = 0; i < KNTWR_COLLIDE_EFFECT_WORDS; ++i)
            sb_fmt(b, "%s\"%s\": %lu", i ? "," : "", effects[i], (unsigned long)r->last.collide_effect_words[i]);
        sb_fmt(b, ", \"per_solver_tick\": {");
        for (i = 0; i < KNTWR_COLLIDE_EFFECT_WORDS; ++i) {
            sb_fmt(b, "%s\"%s\": ", i ? ", " : "", effects[i]);
            sb_ratio(b, r->last.collide_effect_words[i], r->last.collide_words[1]);
        }
        sb_fmt(b, "}");
        static const char *const pipeline[KNTWR_COLLIDE_PIPELINE_WORDS] = {
            "uses", "fallbacks", "order_hits", "order_lookups", "packet_reservations", "rank_rejects",
            "dispatches", "dispatch_us", "barrier_us", "between_us", "validation_us", "drain_us",
            "tracker_dispatch_us", "worker_tracker_rows", "owner_tracker_rows", "extra_chunks",
            "stream_uses", "stream_fallbacks", "fused_validations", "cross_host_rows", "growth_stops", "enemy_fence_rows",
            "owner_registry_us", "owner_bin_us", "owner_rank_us", "owner_order_us", "owner_fold_us", "owner_scatter_us",
            "owner_stores_us", "owner_walk_us", "owner_drain_us", "owner_other_us",
#define COLLIDE_DISPATCH(name) #name "_dispatches", #name "_dispatch_us", #name "_chunks"
            COLLIDE_DISPATCH(gather), COLLIDE_DISPATCH(audit), COLLIDE_DISPATCH(cache), COLLIDE_DISPATCH(classify),
            COLLIDE_DISPATCH(packet), COLLIDE_DISPATCH(incoming), COLLIDE_DISPATCH(reduce), COLLIDE_DISPATCH(commit),
            COLLIDE_DISPATCH(labels), COLLIDE_DISPATCH(plan), COLLIDE_DISPATCH(bucket), COLLIDE_DISPATCH(validation),
            COLLIDE_DISPATCH(run)
#undef COLLIDE_DISPATCH
        };
        sb_fmt(b, "}, \"pipeline\": {");
        for (i = 0; i < KNTWR_COLLIDE_PIPELINE_WORDS; ++i)
            sb_fmt(b, "%s\"%s\": %lu", i ? "," : "", pipeline[i], (unsigned long)r->last.collide_pipeline_words[i]);
        sb_fmt(b, ", \"per_solver_tick\": {");
        for (i = 0; i < KNTWR_COLLIDE_PIPELINE_WORDS; ++i) {
            sb_fmt(b, "%s\"%s\": ", i ? ", " : "", pipeline[i]);
            sb_ratio(b, r->last.collide_pipeline_words[i], r->last.collide_words[1]);
        }
        sb_fmt(b, "}");
        static const char *const tail[KNTWR_COLLIDE_TAIL_WORDS] = {
            "repair_uses", "repair_fallbacks", "repair_records", "repair_cells", "repair_geometry", "repair_membership",
            "refused_identity", "refused_topology", "enemy_last_uses", "enemy_last_fallbacks", "enemy_last_rows",
            "balance_uses", "balance_fallbacks", "packet_mean_us", "packet_longest_us", "packet_tail_us",
            "plan_mean_us", "plan_longest_us", "plan_tail_us",
            "slow_stages", "slow_stage_us", "slow_audit_retries", "slow_repaired", "slow_balanced", "slow_enemy_last",
            "slow_growth_stops", "slow_dispatches", "slow_dispatch_us", "slow_barrier_us", "slow_between_us",
            "slow_contacts", "slow_pairs", "slow_rebuilds", "slow_validations", "slow_runs",
            "slow_gather_us", "slow_audit_us", "slow_cache_us", "slow_classify_us", "slow_packet_us",
            "slow_incoming_us", "slow_reduce_us", "slow_commit_us", "slow_labels_us", "slow_plan_us",
            "slow_bucket_us", "slow_validation_us", "slow_run_us",
            "slow_owner_registry_us", "slow_owner_bin_us", "slow_owner_rank_us", "slow_owner_order_us",
            "slow_owner_fold_us", "slow_owner_scatter_us", "slow_owner_stores_us", "slow_owner_walk_us",
            "slow_owner_drain_us", "slow_owner_other_us"
        };
        sb_fmt(b, "}, \"tail\": {\"slow_above_us\": 18000");
        for (i = 0; i < KNTWR_COLLIDE_TAIL_WORDS; ++i)
            sb_fmt(b, ", \"%s\": %lu", tail[i], (unsigned long)r->last.collide_tail_words[i]);
        static const char *const order[KNTWR_COLLIDE_ORDER_WORDS] = {
            "uses", "fallbacks", "records", "gather_cpu_us", "audit_cpu_us", "cache_cpu_us",
            "classify_cpu_us", "packet_cpu_us", "incoming_cpu_us", "reduce_cpu_us", "commit_cpu_us",
            "labels_cpu_us", "plan_cpu_us", "bucket_cpu_us", "validation_cpu_us", "run_cpu_us"
        };
        sb_fmt(b, "}, \"slot_order\": {");
        for (i = 0; i < KNTWR_COLLIDE_ORDER_WORDS; ++i)
            sb_fmt(b, "%s\"%s\": %lu", i ? "," : "", order[i], (unsigned long)r->last.collide_order_words[i]);
        static const char *const stall_names[] = {"gather", "audit", "cache", "classify", "packet", "incoming",
            "reduce", "commit", "labels", "plan", "bucket", "validation", "run"};
        static const char *const stall_keys[KNTWR_COLLIDE_STALL_STRIDE] = {
            "dispatches", "wall_us", "cpu_us", "worker_lanes", "last_wake_us", "owner_wait_us", "join_us",
            "body_us", "owner_no_claim", "max_wake_us", "max_wait_us", "max_body_us"
        };
        const uint32_t *fold = r->last.collide_fold_words;
        sb_fmt(b, "}, \"fold\": {\"uses\":%u,\"fallbacks\":%u,\"contacts\":%u,\"scatter_us\":%u",
               fold[0],fold[1],fold[2],fold[3]);
        const uint32_t *linked = r->last.contact_batch_words;
        sb_fmt(b, "}, \"reciprocal\": {\"uses\":%u,\"fallbacks\":%u,\"reverse_omitted\":%u,\"linked_uses\":%u,\"linked_fallbacks\":%u",
               linked[0],linked[1],linked[2],linked[3],linked[4]);
        const uint32_t *projection = r->last.collide_projection_words;
        sb_fmt(b, "}, \"projection\": {\"uses\":%u,\"fallbacks\":%u,\"records\":%u,\"recomputed\":%u,\"plans\":%u",
               projection[0],projection[1],projection[2],projection[3],projection[4]);
        const uint32_t *packet = r->last.collide_packet_words;
        sb_fmt(b, "}, \"packet_rows\": {\"uses\":%u,\"fallbacks\":%u,\"middle_stages\":%u",
               packet[0],packet[1],packet[2]);
        for (unsigned phase = 0; phase < _countof(stall_names); ++phase) {
            const uint32_t *m = packet+3+3*phase;
            sb_fmt(b, ",\"%s\":{\"dispatches\":%u,\"wall_us\":%u,\"cpu_us\":%u}", stall_names[phase],m[0],m[1],m[2]);
        }
        const uint32_t *stalls = r->last.collide_stall_words;
        sb_fmt(b, "}, \"stalls\": {");
        for (unsigned cohort = 0; cohort < 2; ++cohort) {
            sb_fmt(b, "%s\"%s\":{", cohort ? "," : "", cohort ? "slow" : "normal");
            for (unsigned phase = 0; phase < _countof(stall_names); ++phase) {
                sb_fmt(b, "%s\"%s\":{", phase ? "," : "", stall_names[phase]);
                for (unsigned j = 0; j < _countof(stall_keys); ++j)
                    sb_fmt(b, "%s\"%s\":%lu", j ? "," : "", stall_keys[j], (unsigned long)*stalls++);
                sb_fmt(b, ",\"helperless\":%u}", r->last.collide_worst_words[13*cohort+phase]);
            }
            sb_fmt(b, "}");
        }
        const uint32_t *worst = r->last.collide_worst_words + 26;
        sb_fmt(b, ",\"worst\":[");
        for (unsigned n=0; n<KNTWR_COLLIDE_WORST_ROWS && worst[1]; ++n, worst+=KNTWR_COLLIDE_WORST_STRIDE) {
            sb_fmt(b, "%s{\"tick\":%u,\"wall_us\":%u,\"pairs\":%u,\"contacts\":%u,\"dispatches\":%u,\"helperless\":%u,\"prefix\":[",
                   n ? "," : "", worst[0], worst[1], worst[2], worst[3], worst[4], worst[5]);
            for (unsigned j=0; j<worst[4] && j<KNTWR_COLLIDE_WORST_DISPATCHES; ++j) {
                const uint32_t *d=worst+6+4*j;
                sb_fmt(b, "%s{\"phase\":\"%s\",\"helpers\":%u,\"wall_us\":%u,\"chunks\":%u}", j ? "," : "",
                       d[0]<_countof(stall_names) ? stall_names[d[0]] : "unknown", d[1],d[2],d[3]);
            }
            sb_fmt(b, "]}");
        }
        sb_fmt(b, "]");
        static const char *const contact_labels[KNTWR_COLLIDE_CONTACT_WORDS] = { KNTWR_COLLIDE_CONTACT_WORD_LABELS };
        sb_fmt(b, "}, \"contact\": {\"metrics\": {");
        for (i = 0; i < KNTWR_COLLIDE_CONTACT_WORDS; ++i)
            sb_fmt(b, "%s\"%s\": %lu", i ? ", " : "", contact_labels[i], (unsigned long)r->last.collide_contact_words[i]);
        sb_fmt(b, "}");
    }
    sb_fmt(b, "}, \"derived\": {\"denominator\": \"solver_ticks\", \"solver_ticks\": %lu, \"stage_calls\": %lu, "
           "\"thread_clock_failures\": %lu, \"phases\": {",
           (unsigned long)r->last.collide_words[1], (unsigned long)r->last.collide_words[0],
           (unsigned long)r->last.collide_words[55]);
    for (i = 0; i < sizeof k_collide_phases/sizeof k_collide_phases[0]; ++i) {
        const uint32_t *w = r->last.collide_words;
        sb_fmt(b, "%s\"%s\": {\"wall_us\": %lu, \"wall_us_per_solver_tick\": ", i ? ", " : "",
               k_collide_phases[i].name, (unsigned long)w[k_collide_phases[i].wall]);
        sb_ratio(b, w[k_collide_phases[i].wall], w[1]);
        if (k_collide_phases[i].thread >= 0) {
            sb_fmt(b, ", \"thread_us\": %lu, \"thread_us_per_solver_tick\": ", (unsigned long)w[k_collide_phases[i].thread]);
            sb_ratio(b, w[k_collide_phases[i].thread], w[1]);
        } else {
            sb_fmt(b, ", \"thread_us\": null, \"thread_us_per_solver_tick\": null");
        }
        if (k_collide_phases[i].nested_in) sb_fmt(b, ", \"nested_in\": \"%s\"}", k_collide_phases[i].nested_in);
        else sb_fmt(b, ", \"nested_in\": null}");
    }
    sb_fmt(b, "}, \"shaped_pairs\": {\"sum\": %lu, \"per_solver_tick\": ", (unsigned long)r->last.collide_words[44]);
    sb_ratio(b, r->last.collide_words[44], r->last.collide_words[1]);
    sb_fmt(b, "}}},\n");
}

/*
 * Receipt schema (JSON; snapshots are measured, never synthetic success):
 * Existing top-level fields: tool, abi, started, finished (UTC publication time),
 * exit_code (null while observing), outcome, game_dir, image_path, image_sha256,
 * image_size, image_sha256_expected, runtime_dll, runtime_sha256, runtime_size,
 * pid, process_created/image_base/runtime_base (when pid != 0), requested_mask,
 * requested, workers, poll_ms, armed, reached_full_activation,
 * remote_thread_outstanding, game_exited, game_exit_code, last_status.
 * last_status is null before a valid sample; otherwise phase, sequence,
 * requested_mask, active_mask, active, error, error_detail, pid, image_base,
 * root, model, generation, monitor_thread, workers, tick, collision_cache_hits,
 * worker_chunks, storage_bytes, retained_bytes, probe (world discovery).
 * Added top-level fields: receipt_complete (bool), replay (absolute path or ""),
 * focus (bool), observe_seconds, exit_game_after_observe (bool).
 * observation: complete (bound reached), elapsed_ms, status_samples,
 * active_generations (distinct successive sampled ACTIVE generation IDs),
 * last_active_generation, active_to_waiting (ACTIVE -> [RESTORING] -> WAITING),
 * reactivations (subsequent ACTIVE after such WAITING), battle_tick_advance
 * (sum of forward tick deltas between consecutive ACTIVE samples of the same
 * generation/model/root; resets and unsampled lifecycle transitions excluded),
 * peak_workers, peak_storage_bytes, peak_retained_bytes.
 * game_shutdown: requested, wm_close_windows (successful posts),
 * forced (TerminateProcess succeeded), error (Win32 error; 0 on success),
 * close_timeout_ms (10000). The retained process handle is the only kill target.
 * tick_trace: null until final analysis (or if never ACTIVE/no complete copy).
 * count=min(written,entries); chronological traversal begins at
 * (head+entries-count)%entries, so model tick resets do not reorder battles.
 * first_tick/last_tick bound that traversal; duration_us/interval_us contain
 * nearest-rank p50/p90/p99/max (first zero interval included). sums_us uses
 * 64-bit totals; duration_share is each sub-phase sum / duration sum (0 when
 * duration sum is 0), with signed remainder to expose overlapping measurements.
 * over_100ms/over_150ms use strict duration thresholds; longest_ticks contains
 * up to 16 descending-duration rows, chronological ties. periodicity counts
 * strict >1.5*p50 durations by floor((tick%100)/10) and tick%10, bins ascending.
 * <receipt>.ticks.bin is the unmodified ABI header and ring; use its header to
 * reconstruct chronology. Two alternating slots retain the last complete copy.
 * --tick-log FILE additionally drains new written entries on every monitor poll
 * (10 ms wait instead of 200 ms), retaining at most 200000 chronological entries.
 * FILE has an 8-byte ASCII NTW2TLOG magic, then uint32 LE abi, entry_size, count,
 * followed by count ABI 8 records (20-byte header).
 * tick_log: {file,count,lost}; lost counts overwritten and capacity-dropped entries.
 * tick_log_summary contains every retained entry's tick, raw QPC start/end,
 * duration_us, interval_us and site5/6/13/18/33/34_us (zero-based ABI sites).
 * Log summary storage grows with the bounded capture; the legacy ring still
 * refreshes once per second when --tick-log is absent.
 * Live rings are observational, not sequence-locked; copying can overlap a tick.
 * Sampling cannot prove transitions that occur entirely between status reads.
 * loco.grid.metrics, loco.parallel.metrics and loco.owned.metrics contain the labelled movement counters.
 * loco.owned.detail.metrics holds all 16 labelled detail words.
 * loco.grid_v2.metrics exports the 16 KNTWR_LOCO_GRID_V2_LABELS words. collide.source exports source/native_stages/owned_stages/owned_refusals.
 * loco_grid_v2_words[16], collide_source_words[4], memory_words[60], then ai_completion_words[24] append at the status tail.
 * loco.grid_build.metrics exports the 16 KNTWR_LOCO_GRID_BUILD_LABELS words.
 * Sample failures/unknown samples and attribution/edge drops/unresolved edges remain explicit, including zeros.
 * ai_completion.metrics labels native planner duration and same-tick barrier wait count/sum/max plus disjoint
 * <=8/16/32/64/128/256/512/1024/>1024 ms histograms; no between-tick parked time is included.
 * memory.metrics labels the raw memory row: module bytes, activation/post-allocation/minimum available VA (low/high pairs),
 * samples, budget refusals and capacities. Total includes image and runtime-owned thread stack reservations, not game/driver memory.
 * Memory version 2 appends LOCO allocation detail and sticky budget fallback/release fields; original 28 indices are unchanged.
 * Memory version 3 appends native grid shift/inclusive maximum/dimension and catalog backing byte/count categories; cell_capacity includes native stride padding.
 * loco.owned.phase.metrics exports all 32 labelled phase words; derived ratios use stage calls, dispatches, chunks, worker entities or fallback entities as named and are null on zero denominators.
 * loco.owned.load.metrics exports activation preparation, model/capacity refusals and chunk CPU/wall diagnostics; storage is prepared once per generation before hooks publish.
 * Owned chunks are entity ranges claimed atomically by the pool, with one dispatch per stage, not per-unit dispatches.
 */
static BOOL write_receipt(Run *r, int exit_code)
{
    Sb b;
    /* Four MAXP strings, <=6 JSON bytes per UTF-16 unit, plus the trace summary,
       raw-QPC tick rows, decoded counters and raw status arrays. */
    static char storage[MAXP * 24u + 16u * (256u + KNTWR_TIMED_SITES * 128u) +
                        KNTWR_TIMED_SITES * 192u + KNTWR_TRACE_ENTRIES * 192u +
                        1024u * 1024u];
    char ts[48];
    FILETIME now;
    wchar_t tmp[MAXP + 8];
    HANDLE h;
    DWORD w;
    BOOL ok = FALSE;
    memset(&b, 0, sizeof b);
    b.p = storage;
    b.cap = sizeof storage;
    if (r->opt.tick_log[0] || r->orders.stream) {
        TickLog *log = &r->tick_log;
        /* 512 bytes exceeds a summary row even at maximum uint32/uint64
           values; include the additional escaped MAXP path separately.
           Reuse this allocation until the capture capacity grows. */
        size_t capacity = sizeof storage + MAXP * 6u + (size_t)log->capacity * 512u;
        if (r->orders.stream) capacity += MAXP * 6u + (size_t)r->orders.capacity * 384u;
        if (capacity > log->receipt_capacity) {
            char *p = log->receipt_storage
                ? (char *)HeapReAlloc(GetProcessHeap(), 0, log->receipt_storage, capacity)
                : (char *)HeapAlloc(GetProcessHeap(), 0, capacity);
            if (!p) {
                errsay(L"unable to allocate the tick log receipt buffer.\n");
                return FALSE;
            }
            log->receipt_storage = p;
            log->receipt_capacity = capacity;
        }
        b.p = log->receipt_storage;
        b.cap = log->receipt_capacity;
    }
    GetSystemTimePreciseAsFileTime(&now);
    sb_put(&b, "{\n", 2);
    sb_fmt(&b, "  \"tool\": \"KNTWR.exe\",\n  \"abi\": %u,\n", KNTWR_ABI);
    if (r->orders.stream) sb_orders(&b,&r->orders);
    if (r->opt.sample_stream[0]) {
        char binding_json[512];
        if (!kntwr_sample_collector_binding_json(&r->sample_stream, exit_code >= 0,
                !r->opt.timer_stream[0] || r->timer_stream.complete, binding_json, sizeof binding_json)) b.oom = TRUE;
        else sb_fmt(&b, "  %s,\n", binding_json);
    }
    iso_time(&r->t_start, ts, sizeof ts);
    sb_fmt(&b, "  \"started\": \"%s\",\n", ts);
    iso_time(&now, ts, sizeof ts);
    sb_fmt(&b, "  \"finished\": \"%s\",\n", ts);
    if (exit_code < 0)
        sb_fmt(&b, r->opt.sample_stream[0] ? "  \"exit_code\": null,\n  \"outcome\": " :
               "  \"receipt_complete\": false,\n  \"exit_code\": null,\n  \"outcome\": ");
    else if (r->opt.sample_stream[0])
        sb_fmt(&b, "  \"exit_code\": %d,\n  \"outcome\": ", exit_code);
    else
        sb_fmt(&b, "  \"receipt_complete\": true,\n  \"exit_code\": %d,\n  \"outcome\": ", exit_code);
    sb_wstr(&b, r->outcome ? r->outcome : L"unknown");
    sb_put(&b, ",\n  \"game_dir\": ", 16);
    sb_wstr(&b, r->game_dir);
    sb_put(&b, ",\n  \"image_path\": ", 18);
    sb_wstr(&b, r->exe_path);
    sb_fmt(&b, ",\n  \"image_sha256\": \"%s\",\n  \"image_size\": %I64u,\n  \"image_sha256_expected\": \"%s\",\n", r->exe_sha,
           (unsigned long long)r->exe_size, KNTWR_IMAGE_SHA256);
    sb_fmt(&b, "  \"image_on_disk\": \"%s\",\n  \"image_sha256_stock_expected\": \"%s\",\n",
           r->exe_is_stock ? "stock" : "unknown", KNTWR_STOCK_IMAGE_SHA256);
    {
        const kntwr_gp_report *g = &r->gp_rep;
        sb_fmt(&b, "  \"gameplay_patch\": {\n    \"on_disk\": \"%s\",\n    \"applied\": %s,\n    \"status\": %lu,\n"
                   "    \"runs_total\": %lu,\n    \"runs_header\": %lu,\n    \"runs_applied\": %lu,\n    \"runs_skipped\": %lu,\n    \"bytes_applied\": %lu,\n"
                   "    \"fixups_stock_unrelocated\": %lu,\n    \"fixups_patched_relocated\": %lu,\n"
                   "    \"sections_mapped\": %lu,\n    \"section_bytes\": %lu,\n    \"section_fixups\": %lu,\n"
                   "    \"section_base_va\": \"0x%08lX\",\n    \"proof_site_va\": \"0x%08lX\",\n    \"proof_target_va\": \"0x%08lX\",\n"
                   "    \"proof_site_bytes\": \"%02x%02x%02x%02x%02x\",\n    \"proof_section_va\": \"0x%08lX\",\n"
                   "    \"proof_section_bytes\": \"%02x%02x%02x%02x%02x%02x%02x%02x\",\n    \"live_verified\": %s,\n    \"d3d9_swap\": %s,\n"
                   "    \"mss32_on_disk\": \"%s\",\n    \"mss32_applied\": %s,\n    \"mss32_runs_applied\": %lu,\n    \"mss32_bytes_applied\": %lu\n  },\n",
               r->exe_is_stock ? "stock" : "unknown", r->gp_applied ? "true" : "false", (unsigned long)g->status,
               (unsigned long)g->runs_total, (unsigned long)g->runs_header, (unsigned long)g->runs_applied, (unsigned long)g->runs_skipped, (unsigned long)g->bytes_applied,
               (unsigned long)g->fixups_stock_unrelocated, (unsigned long)g->fixups_patched_relocated,
               (unsigned long)g->sections_mapped, (unsigned long)g->section_bytes, (unsigned long)g->section_fixups,
               (unsigned long)g->section_base_va, (unsigned long)g->proof_site_va, (unsigned long)g->proof_target_va,
               g->proof_site_bytes[0], g->proof_site_bytes[1], g->proof_site_bytes[2], g->proof_site_bytes[3], g->proof_site_bytes[4],
               (unsigned long)g->proof_section_va,
               g->proof_section_bytes[0], g->proof_section_bytes[1], g->proof_section_bytes[2], g->proof_section_bytes[3],
               g->proof_section_bytes[4], g->proof_section_bytes[5], g->proof_section_bytes[6], g->proof_section_bytes[7],
               r->gp_live_verified ? "true" : "false",
               r->gp_applied ? "true" : "false",
               k_mss_state_name[r->mss32_state], r->mss32_applied ? "true" : "false",
               (unsigned long)r->mss32_rep.runs_applied, (unsigned long)r->mss32_rep.bytes_applied);
    }
    {
        const kntwr_gp_reserve *v = &r->gp_rsv;
        const kntwr_gp_reserve_report *s = &r->gp_rsv_rep;
        const kntwr_gp_remalloc_diag *d = &r->gp_rep.remap;
        sb_fmt(&b, "  \"launch_reserve\": {\n    \"active\": %s,\n    \"predicted_base\": \"0x%08lX\",\n    \"reserve_base\": \"0x%08lX\",\n"
                   "    \"reserve_size\": \"0x%08lX\",\n    \"stock_size_of_image\": \"0x%08lX\",\n    \"patched_size_of_image\": \"0x%08lX\",\n"
                   "    \"hook_installed\": %s,\n    \"hook_restored\": %s,\n    \"calls_seen\": %lu,\n    \"calls_modified\": %lu,\n"
                   "    \"reject\": %lu,\n    \"hook_ntstatus\": \"0x%08lX\",\n    \"status\": %lu,\n    \"stage\": \"%s\",\n    \"code\": \"0x%08lX\",\n"
                   "    \"code_is_ntstatus\": %s,\n    \"error\": ",
               v->reserve_size ? "true" : "false", (unsigned long)v->predicted_base, (unsigned long)v->reserve_base,
               (unsigned long)v->reserve_size, (unsigned long)v->stock_soi, (unsigned long)v->patched_soi,
               v->hook_installed ? "true" : "false", v->hook_restored ? "true" : "false",
               (unsigned long)v->calls_seen, (unsigned long)v->calls_modified, (unsigned long)v->reject,
               (unsigned long)v->hook_ntstatus, (unsigned long)s->status, kntwr_gp_reserve_stage_name(s->stage),
               (unsigned long)s->code, s->code_is_ntstatus ? "true" : "false");
        sb_astr(&b, s->error);
        sb_fmt(&b, ",\n    \"gameplay_patch_error\": ");
        sb_astr(&b, r->gp_rep.error);
        sb_fmt(&b, ",\n    \"gameplay_patch_phase\": %lu,\n    \"remap\": {\"stage\": \"%s\", \"code\": \"0x%08lX\", \"code_is_ntstatus\": %s, \"mutated\": %s, "
                   "\"region_base\": \"0x%08lX\", \"region_size\": \"0x%08lX\", \"region_state\": \"0x%08lX\", \"region_type\": \"0x%08lX\", "
                   "\"region_alloc_base\": \"0x%08lX\"}\n  },\n",
               (unsigned long)r->gp_rep.phase, kntwr_gp_remalloc_stage_name(d->stage), (unsigned long)d->code, d->code_is_ntstatus ? "true" : "false",
               d->mutated ? "true" : "false", (unsigned long)d->region_base, (unsigned long)d->region_size, (unsigned long)d->region_state,
               (unsigned long)d->region_type, (unsigned long)d->region_alloc_base);
    }
    sb_put(&b, "  \"runtime_dll\": ", 17);
    sb_wstr(&b, r->dll_path);
    sb_fmt(&b, ",\n  \"runtime_sha256\": \"%s\",\n  \"runtime_size\": %I64u,\n", r->dll_sha, (unsigned long long)r->dll_size);
    sb_fmt(&b, "  \"pid\": %lu,\n", (unsigned long)r->pid);
    if (r->pid) {
        iso_time(&r->created, ts, sizeof ts);
        sb_fmt(&b, "  \"process_created\": \"%s\",\n  \"image_base\": \"0x%08lX\",\n  \"runtime_base\": \"0x%08lX\",\n", ts,
               (unsigned long)r->exe_base, (unsigned long)r->dll_base);
    }
    sb_fmt(&b, "  \"requested_mask\": %lu,\n  \"requested\": ", (unsigned long)r->cfg.enabled_mask);
    sb_mask(&b, r->cfg.enabled_mask);
    sb_fmt(&b, ",\n  \"workers\": %lu,\n  \"poll_ms\": %lu,\n", (unsigned long)r->cfg.workers, (unsigned long)r->cfg.poll_ms);
    {
        char timer_json[2048];
        if (r->opt.timer_stream[0] && r->opt.sample_stream[0] && !r->sample_stream.available) {
            _snprintf_s(timer_json, sizeof timer_json, _TRUNCATE,
                "{\"schema\":\"kntwr.timer-stream/9.0\",\"available\":false,\"complete\":false,"
                "\"declaration_collected\":%s,\"incomplete\":%s,\"loss_count_known\":%I64u,"
                "\"loss_count_unknown\":%s,\"reason\":\"shared sample binding pending\"}",
                r->timer_stream.saw_status ? "true" : "false", r->timer_stream.incomplete ? "true" : "false",
                (unsigned long long)r->timer_stream.observed_loss, r->timer_stream.unknown_loss ? "true" : "false");
        } else if (!kntwr_timer_collector_receipt_json(&r->timer_stream, r->exe_sha, r->dll_sha,
                                                       timer_json, sizeof timer_json)) {
            b.oom = TRUE;
        }
        if (!b.oom) sb_fmt(&b, "  \"timer_stream\": %s,\n", timer_json);
    }
    if (r->opt.sample_stream[0]) {
        char sample_json[2048];
        if (!kntwr_sample_collector_receipt_json(&r->sample_stream, sample_json, sizeof sample_json)) b.oom = TRUE;
        else sb_fmt(&b, "  \"sample_stream\": %s,\n", sample_json);
    }
    sb_fmt(&b, "  \"loco_flags\": %lu,\n  \"collide_flags\": %lu,\n  \"ai_prepass_flags\": %lu,\n"
               "  \"ai_ctrl_flags\": %lu,\n  \"gameplay_flags\": %lu,\n  \"army_solver_flags\": %lu,\n"
               "  \"scheduling_flags\": %lu,\n  \"va_watch_flags\": %lu,\n",
           (unsigned long)r->cfg.loco_flags, (unsigned long)r->cfg.collide_flags, (unsigned long)r->cfg.ai_prepass_flags,
           (unsigned long)r->cfg.ai_ctrl_flags, (unsigned long)r->cfg.gameplay_flags, (unsigned long)r->cfg.army_solver_flags,
           (unsigned long)r->cfg.scheduling_flags, (unsigned long)r->cfg.va_watch_flags);
    sb_fmt(&b, "  \"va_floor_mib\": %lu,\n  \"va_hole_mib\": %lu,\n",
           (unsigned long)(KNTWR_MEMORY_MIN_AVAIL_VIRTUAL >> 20), (unsigned long)(KNTWR_MEMORY_MIN_LARGEST_HOLE >> 20));
    sb_fmt(&b, "  \"cavalry_orbit\": %s,\n", (r->opt.mask & KNTWR_CAVALRY_ORBIT) ? "true" : "false");
    sb_fmt(&b, "  \"crash_dumps\": %s,\n", (r->cfg.gameplay_flags & KNTWR_CRASH_DUMPS) ? "true" : "false");
    sb_fmt(&b, "  \"armed\": %s,\n  \"reached_full_activation\": %s,\n  \"remote_thread_outstanding\": %s,\n",
           r->ever_armed ? "true" : "false", r->ever_full ? "true" : "false", r->remote_leaked ? "true" : "false");
    sb_fmt(&b, "  \"game_exited\": %s,\n  \"game_exit_code\": %lu,\n", r->game_exited ? "true" : "false",
           (unsigned long)(r->game_exited ? r->game_exit : 0));
    sb_fmt(&b, "  \"replay\": ");
    sb_wstr(&b, r->opt.replay);
    sb_fmt(&b, ",\n  \"focus\": %s,\n  \"observe_seconds\": %lu,\n  \"exit_game_after_observe\": %s,\n",
           r->opt.focus ? "true" : "false", (unsigned long)r->opt.observe_s,
           r->opt.exit_game_after_observe ? "true" : "false");
    sb_fmt(&b, "  \"observation\": {\n    \"complete\": %s,\n    \"elapsed_ms\": %I64u,\n"
           "    \"status_samples\": %I64u,\n    \"active_generations\": %lu,\n"
           "    \"last_active_generation\": %lu,\n    \"active_to_waiting\": %lu,\n"
           "    \"reactivations\": %lu,\n    \"battle_tick_advance\": %I64u,\n"
           "    \"peak_workers\": %lu,\n    \"peak_storage_bytes\": %lu,\n    \"peak_retained_bytes\": %lu\n  },\n",
           r->observation_complete ? "true" : "false", (unsigned long long)r->observed_ms,
           (unsigned long long)r->status_samples, (unsigned long)r->active_generations,
           (unsigned long)r->last_active_generation, (unsigned long)r->battle_returns,
           (unsigned long)r->battle_reactivations, (unsigned long long)r->battle_tick_advance,
           (unsigned long)r->peak_workers, (unsigned long)r->peak_storage_bytes,
           (unsigned long)r->peak_retained_bytes);
    sb_fmt(&b, "  \"game_shutdown\": {\n    \"requested\": %s,\n    \"wm_close_windows\": %lu,\n"
           "    \"forced\": %s,\n    \"error\": %lu,\n    \"close_timeout_ms\": 10000\n  },\n",
           r->game_close_requested ? "true" : "false", (unsigned long)r->game_close_windows,
           r->game_terminated ? "true" : "false", (unsigned long)r->game_stop_error);
    sb_trace(&b, r->trace);
    sb_tick_log(&b, r);
    if (attribution_enabled(r)) sb_tick_clocks(&b, r);
    else sb_fmt(&b, "  \"tick_clocks\": {\"enabled\":false},\n");
    if (r->opt.profile_site)
        sb_fmt(&b, "  \"profile_site\": %lu,\n", (unsigned long)(r->opt.profile_site - 1));
    sb_profile_modules(&b, r);
    sb_capacity(&b, r);
    sb_collide(&b, r);
    sb_loco(&b, r);
    sb_army_solver(&b, r);
    if (r->have_status) {
        const uint32_t *w = r->last.alloc_census_words;
        sb_fmt(&b, "  \"alloc_fix\": {\"version\": %u, \"enabled\": %u, \"mode\": %u, \"hook_faults\": %u, "
                   "\"fix_freed_blocks\": %u, \"fix_freed_bytes\": %u, \"fix_active_sites\": %u},\n",
               w[0], w[1], w[2], w[8], w[19], w[20], w[21]);
    } else sb_fmt(&b, "  \"alloc_fix\": null,\n");
    if (r->have_status)
        sb_fmt(&b, "  \"army_queue_pack\": {\"uses\": %lu, \"fallbacks\": %lu},\n",
               (unsigned long)r->last.queue_pack_words[0], (unsigned long)r->last.queue_pack_words[1]);
    else sb_fmt(&b, "  \"army_queue_pack\": null,\n");
    if (r->have_status) {
        const uint32_t *q = r->last.army_queue_words;
        sb_fmt(&b, "  \"army_queue_slots\": {\"precomputed\": %lu, \"consumed\": %lu, \"mismatched\": %lu, "
                   "\"unused\": %lu, \"fallbacks\": %lu, \"forced_uses\": %lu, \"forced_fallbacks\": %lu},\n",
               (unsigned long)q[0], (unsigned long)q[1], (unsigned long)q[2],
               (unsigned long)q[3], (unsigned long)q[4], (unsigned long)q[5], (unsigned long)q[6]);
    } else sb_fmt(&b, "  \"army_queue_slots\": null,\n");
    if (r->have_status) {
        const uint32_t *q = r->last.army_sample_words;
        const char *parts[] = {"bounds", "fatigue", "aggregate", "r2_distance", "path_assignment"};
        sb_fmt(&b, "  \"army_samples\": {");
        for (unsigned i = 0; i < _countof(parts); ++i)
            sb_fmt(&b, "%s\"%s\": {\"uses\": %lu, \"fallbacks\": %lu}", i ? "," : "", parts[i], (unsigned long)q[2*i], (unsigned long)q[2*i+1]);
        const char *peaks[] = {"other", "fsm", "relayout"};
        for (unsigned i = 0; i < _countof(peaks); ++i) {
            const unsigned base = i ? 11+2*i : 10, cost = 17+2*i, detail = 23+4*i;
            sb_fmt(&b, ", \"peak_%s\": {\"vtable\": %u, \"men\": %u, \"solve_us\": %u, \"iterations\": %u, "
                       "\"tick\": %u, \"command_type_va\": %u, \"total_us\": %u, \"outside_solver_us\": %u",
                   peaks[i], q[base], q[base+1], q[cost], q[cost+1], q[detail], q[detail+1], q[detail+2], q[detail+3]);
            if (!i) sb_fmt(&b, ", \"slot\": %u", q[12]);
            if (i != 1) sb_fmt(&b, ", \"child_va\": %u, \"child_us\": %u", q[61+i], q[62+i]);
            sb_fmt(&b, "}");
        }
        const char *buckets[] = {"under_100us", "100us_to_1ms", "1_to_10ms", "10_to_50ms", "50ms_plus"};
        sb_fmt(&b, ", \"unit_update\": {");
        for (unsigned i = 0; i < _countof(buckets); ++i) {
            const uint32_t *row = q+35+3*i;
            sb_fmt(&b, "%s\"%s\": {\"calls\": %u, \"sum_us\": %llu}", i ? ", " : "", buckets[i], row[0],
                   ((unsigned long long)row[2] << 32) | row[1]);
        }
        sb_fmt(&b, "}, \"search\": {\"uses\": %u, \"fallbacks\": %u}, "
                   "\"r2_limited\": {\"uses\": %u, \"fallbacks\": %u}, "
                   "\"r2_distance_misses\": {\"no_vector\": %u, \"order\": %u, \"environment\": %u}, ",
               q[50], q[51],
               q[52], q[53], q[54], q[55], q[56]);
        const uint32_t *p = q+KNTWR_ARMY_ORDINARY_BASE;
        const char *categories[] = {"bounds","fatigue","aggregate","queue_slots","r2","fsm","commands","reissue","other"};
        sb_fmt(&b, "\"under_1ms_us\": {");
        for (unsigned i=0; i<_countof(categories); ++i)
            sb_fmt(&b,"%s\"%s\": %llu",i ? ", " : "",categories[i],((unsigned long long)p[2*i+1]<<32)|p[2*i]);
        sb_fmt(&b,"}, \"reissue\": {\"calls\": %u, \"men\": %u, \"sum_us\": %llu, \"requests\": %u}, ",
               p[18],p[19],((unsigned long long)p[21]<<32)|p[20],p[22]);
        const char *work[] = {"batch","worker_pack","solver_rows","wide_targets"};
        for (unsigned i=0; i<_countof(work); ++i)
            sb_fmt(&b,"\"%s\": {\"uses\": %u, \"fallbacks\": %u}, ",
                   work[i], p[23+2*i],p[24+2*i]);
        const char *extra[] = {"batch_units","formation_seed","target_seed","nearby","nearest","cursor","regions"};
        for (unsigned i=0; i<_countof(extra); ++i)
            sb_fmt(&b,"\"%s\": {\"uses\": %u, \"fallbacks\": %u}, ",
                   extra[i], p[42+2*i],p[43+2*i]);
        const uint32_t *tail = r->last.army_tail_words;
        const char *tail_names[] = {"stage_rows","bid_scores","steep_search","bid_resolver"};
        for (unsigned i=0; i<_countof(tail_names); ++i)
            sb_fmt(&b,"\"%s\": {\"uses\": %u, \"fallbacks\": %u}, ",
                   tail_names[i], tail[2*i],tail[2*i+1]);
        sb_fmt(&b,"\"flanks\": {\"uses\": %u, \"fallbacks\": %u}, "
                  "\"relayout_threshold\": {\"uses\": %u, \"fallbacks\": %u}, ",
               tail[52], tail[53], tail[54], tail[55]);
        const uint32_t *pr = r->last.army_projection_words;
        sb_fmt(&b,"\"flank_misses\":{\"side\":%u,\"capacity\":%u,\"structure\":%u,\"changed\":%u,\"legacy\":%u},"
               "\"stage_row_misses\":{\"missing\":%u,\"role\":%u,\"selection\":%u,\"changed\":%u,\"overlay\":%u,\"list\":%u,\"tail\":%u},"
               "\"mounted_rows\":%u,\"tail_rows\":%u,",pr[0],pr[1],pr[2],pr[3],pr[4],pr[5],pr[6],pr[7],pr[8],pr[9],pr[10],pr[11],pr[12],pr[13]);
        const char *project_names[] = {"order_target","controller_scan","bid_batch","group_search"};
        for (unsigned i=0;i<4;++i) {
            const uint32_t *p=pr+(i==3?30:14+2*i);
            sb_fmt(&b,"\"%s\":{\"uses\":%u,\"fallbacks\":%u},",project_names[i], p[0],p[1]);
        }
        sb_fmt(&b,"\"planner_corridor\":{\"uses\":%u,\"fallbacks\":%u},",
               r->last.army_corridor_words[0],r->last.army_corridor_words[1]);
        const uint32_t *costs=r->last.army_cost_words;
        const char *seed_names[]={"formation","target"};
        for (unsigned i=0;i<2;++i) {
            const uint32_t *v=costs+9*i;
            sb_fmt(&b,"\"%s_joint_seed\":{\"uses\":%u,\"fallbacks\":%u,"
                   "\"ineligible\":%u,\"sparse\":%u,\"nonfinite\":%u,\"too_few\":%u,"
                   "\"identity\":%u,\"equal\":%u,\"higher\":%u,\"primary\":%u},",
                   seed_names[i],
                   v[8],v[0]+v[1]+v[2]+v[3]+v[4]+v[5]+v[6],v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7]);
        }
        const char *cost_fields[]={"tick","stage_us","prepare_us","units","unit_us","peak_va","peak_us",
            "formation_calls","formation_us","formation_iterations","ranged_calls","ranged_us","ranged_iterations",
            "limited_calls","limited_us","projected_calls","projected_us","fsm_6488e0_calls","fsm_6488e0_outside_us",
            "command_564870_outside_us","r2_outside_us","other_callbacks_outside_us","unit_rest_us","stage_rest_us"};
        const uint32_t *st=r->last.army_settled_words;
        const uint32_t *issue=r->last.army_issue_words;
        sb_fmt(&b,"\"first_slots\":{\"jobs\":%u,\"ready\":%u,\"uses\":%u,\"fallbacks\":%u},"
               "\"settled_sources\":{\"unit\":%u,\"unit_used\":%u,\"surface\":%u,\"surface_used\":%u,"
               "\"completed\":%u,\"completed_used\":%u,\"fsm\":%u,\"move\":%u,\"queue\":%u,"
               "\"missing_path\":%u,\"missing_layout\":%u,\"missing_other\":%u},",
               issue[4],issue[5],issue[6],issue[7],
               issue[0],issue[1],issue[2],issue[3],issue[8],issue[9],issue[10],issue[11],issue[12],issue[13],issue[14],issue[15]);
        const uint32_t *ring=r->last.army_ring_words;
        sb_fmt(&b,"\"ring_moves\":{\"selected\":%u,\"issued\":%u,\"admitted\":%u,\"uses\":%u,\"fallbacks\":%u,"
               "\"cancelled\":%u,\"reordered\":%u,\"replaced\":%u,\"waiting\":%u,\"changed\":%u,\"far\":%u,\"ready_far\":%u,"
               "\"cache_past\":%u,\"cache_busy\":%u,\"straight_units\":%u,\"straight_men\":%u,\"unused\":%u},",
               ring[0],ring[1],ring[2],ring[3],ring[0]-ring[3],ring[4],ring[5],ring[6],ring[7],ring[8],ring[9],ring[10],
               ring[11],ring[12],ring[13],ring[14],ring[15]);
        const uint32_t *fm=r->last.army_far_words;
        sb_fmt(&b,"\"far_forced\":{\"selected\":%u,\"prepared\":%u,\"issued\":%u,\"admitted\":%u,"
               "\"uses\":%u,\"fallbacks\":%u,\"unused\":%u,\"seam\":%u,\"forward\":%u,\"origin\":%u,\"deferred\":%u,"
               "\"not_forced\":%u,\"geometry\":%u,\"cursor\":%u,\"changed\":%u,\"rows\":%u},"
               "\"terminal_slots\":{\"ready\":%u,\"uses\":%u,\"fallbacks\":%u},\"flank_lists\":{\"uses\":%u,\"fallbacks\":%u},",
               fm[0],fm[1],fm[2],fm[3],fm[4],fm[0]-fm[4],fm[5],fm[6],fm[7],fm[8],fm[9],fm[10],fm[11],fm[12],fm[13],fm[19],
               fm[14],fm[15],fm[16],fm[17],fm[18]);
        const uint32_t *lm=r->last.army_lazy_words;
        sb_fmt(&b,"\"lazy_moves\":{\"due\":%u,\"periodic\":%u,\"ready\":%u,\"prepared\":%u,"
               "\"uses\":%u,\"periodic_uses\":%u,\"ready_uses\":%u,\"fallbacks\":%u,\"unused\":%u},",
               lm[0],lm[1],lm[2],lm[3],lm[4]+lm[5],lm[4],lm[5],lm[6],lm[7]);
        const uint32_t *gen=r->last.army_generation_words;
        const uint32_t *obj=r->last.army_objective_words;
        const uint32_t *policy=r->last.army_policy_words;
        const uint32_t *compact=r->last.army_compact_words;
        sb_fmt(&b,"\"compact_pairs\":{\"uses\":%u,\"fallbacks\":%u},"
               "\"officer_rows\":{\"prepared\":%u,\"uses\":%u,\"fallbacks\":%u},"
               "\"terminal_cursor\":{\"installed\":%s,\"uses\":%u,\"fallbacks\":%u,\"pin_failures\":%u},",
               compact[0],compact[1],
               compact[8],
               compact[2],compact[3],compact[4] ? "true":"false",compact[5],compact[6],compact[7]);
        sb_fmt(&b,"\"planner_objectives\":{\"uses\":%u,\"fallbacks\":%u,"
               "\"prefix_hits\":%u,\"prefix_misses\":%u,\"corridor_hits\":%u,\"corridor_misses\":%u,"
               "\"enemy_scans\":%u,\"native_scans\":%u,\"melee_rejects\":%u,\"melee_native\":%u,"
               "\"missile_rejects\":%u,\"missile_native\":%u,\"group_lookups\":%u,\"group_reuses\":%u,"
               "\"native_generators\":%u,\"storage_bytes\":%u,\"code_bytes\":%u},",
               obj[12],obj[13],obj[0],obj[1],obj[2],obj[3],
               obj[4],obj[5],obj[6],obj[7],obj[8],obj[9],obj[10],obj[11],policy[4],policy[5],policy[6]);
        sb_fmt(&b,"\"planner_generation\":{\"uses\":%u,\"fallbacks\":%u,"
               "\"endpoint_hits\":%u,\"endpoint_misses\":%u,\"same_cell\":%u,\"route_searches\":%u,\"collectors\":%u,"
               "\"endpoint_us\":%u,\"route_us\":%u,\"collector_us\":%u},",
               gen[0],gen[1],gen[2],gen[3],gen[4],gen[5],gen[6],gen[7],gen[8],gen[9]);
        sb_fmt(&b,"\"r2_generation\":{\"prepared\":%u,\"uses\":%u,\"fallbacks\":%u,\"unused\":%u,"
               "\"forced_prepared\":%u,\"forced_uses\":%u,\"first_misses\":%u,\"repeat_misses\":%u,"
               "\"outside_r2\":%u,\"issued_r2\":%u,\"existing_r2\":%u,\"unprojected_r2\":%u},",
               gen[10],gen[11],gen[12],gen[13],gen[14],gen[15],gen[16],gen[17],policy[0],policy[1],policy[2],policy[3]);
        const uint32_t *burst=r->last.army_burst_words;
        sb_fmt(&b,"\"burst_batches\":{\"uses\":%u,\"fallbacks\":%u,\"peak_lanes\":%u,"
               "\"implicit\":{\"prepared\":%u,\"uses\":%u,\"fallbacks\":%u},"
               "\"first_slots\":{\"prepared\":%u,\"uses\":%u,\"fallbacks\":%u},"
               "\"crossing\":{\"prepared\":%u,\"uses\":%u,\"fallbacks\":%u,\"unused\":%u,\"stale\":%u},"
               "\"missing\":{\"forced\":%u,\"r2\":%u,\"layout\":%u,\"other\":%u}},",
               burst[0],burst[1],burst[2],burst[3],burst[4],burst[5],
               burst[6],burst[7],burst[8],burst[9],burst[10],burst[11],burst[12],burst[13],burst[14],burst[15],burst[16],burst[17]);
        const uint32_t *dest=r->last.army_destination_words;
        sb_fmt(&b,"\"destinations\":{\"selected\":%u,\"prepared\":%u,\"admitted\":%u,"
               "\"uses\":%u,\"path\":%u,\"layout\":%u,\"late\":%u,\"changed\":%u,\"container\":%u,\"unused\":%u,\"rows\":%u,"
               "\"build_failed\":{\"geometry\":%u,\"roles\":%u,\"small\":%u,\"solve\":%u},"
               "\"cached\":%u,\"cached_uses\":%u,\"queue\":%u,\"queue_uses\":%u,\"existing_uses\":%u},",
               dest[0],dest[1],dest[2],dest[3]+dest[4],
               dest[3],dest[4],dest[5],dest[6],dest[7],dest[8],dest[9],dest[10],dest[11],dest[12],dest[13],
               dest[14],dest[15],dest[16],dest[17],dest[18]);
        sb_fmt(&b,"\"settled\":{\"prepared\":%u,\"uses\":%u,\"fallbacks\":%u,"
               "\"missing\":%u,\"command\":%u,\"membership\":%u,\"pose\":%u,\"slots\":%u,\"policy\":%u,"
               "\"build_failed\":%u,\"unused\":%u,\"path\":%u,\"layout\":%u,\"queue\":%u},"
               "\"order_copy\":{\"uses\":%u,\"fallbacks\":%u},"
               "\"formation_higher\":{\"calls\":%u,\"owner_us\":%u},\"ranged_too_few\":{\"calls\":%u,\"owner_us\":%u},"
               "\"dispatch_overflow\":%u,\"slow_ticks\":[",
               st[0],st[1],st[2]+st[3]+st[4]+st[5]+st[6]+st[7],st[2],st[3],st[4],st[5],st[6],st[7],
               st[8],st[9],st[10],st[11],st[12],st[13],st[14],st[15],st[16],st[17],st[18],st[19]);
        for (unsigned i=0;i<KNTWR_ARMY_COST_ROWS;++i) {
            const uint32_t *v=costs+KNTWR_ARMY_COST_BASE+i*KNTWR_ARMY_COST_STRIDE;
            if (!v[1]) break;
            sb_fmt(&b,"%s{",i ? "," : "");
            for (unsigned k=0;k<_countof(cost_fields);++k)
                sb_fmt(&b,"%s\"%s\":%u",k ? "," : "",cost_fields[k],v[k]);
            const uint32_t *d=st+KNTWR_ARMY_SETTLED_BASE+i*KNTWR_ARMY_SETTLED_STRIDE;
            const uint32_t *fp=fm+KNTWR_ARMY_FAR_BASE+i*KNTWR_ARMY_FAR_STRIDE;
            if (fp[0]==v[0]) sb_fmt(&b,",\"forced_ring\":%u,\"forced_ready\":%u,\"forced_other\":%u,"
                                    "\"forced_published\":%u,\"far_published\":%u",fp[1],fp[2],fp[3],fp[4],fp[5]);
            const uint32_t *op=lm+KNTWR_ARMY_LAZY_BASE+i*KNTWR_ARMY_ORIGIN_STRIDE;
            if (op[0]==v[0]) sb_fmt(&b,",\"owner_ordinary\":%u,\"owner_cache\":%u,\"owner_command\":%u,"
                "\"published_ordinary\":%u,\"published_cache\":%u,\"published_command\":%u",op[1],op[2],op[3],op[4],op[5],op[6]);
            if (d[0]==v[0]) {
                static const char *const kinds[]={"samples","rows","exchange","settled"};
                sb_fmt(&b,",\"prepared\":%u,\"published\":%u,\"solve_batch_us\":%u,"
                       "\"higher\":%u,\"higher_owner_us\":%u,\"too_few\":%u,\"too_few_owner_us\":%u,"
                       "\"owner_formation_calls\":%u,\"dispatches\":[",d[1],d[2],d[3],d[4],d[5],d[6],d[7],d[9]);
                for (unsigned j=0;j<d[8] && j<128;++j) {
                    const unsigned claim=(d[10+j/4]>>(8*(j%4)))&255;
                    sb_fmt(&b,"%s{\"kind\":\"%s\",\"helpers\":%u}",j ? "," : "",kinds[claim>>6],claim&63);
                }
                sb_fmt(&b,"]");
            }
            sb_fmt(&b,"}");
        }
        sb_fmt(&b,"],");
        sb_fmt(&b,"\"planner\":{\"calls\":%u,\"sum_us\":%I64u,\"max_us\":%u,\"reset_us\":%u,\"generate_us\":%u,"
               "\"locked_us\":%u,\"resolve_us\":%u,\"validate_us\":%u,\"orders_us\":%u},",
               pr[26],status_u64(pr+27),pr[29],pr[20],pr[21],pr[22],pr[23],pr[24],pr[25]);
        sb_fmt(&b,"\"under_1ms_detail\": [");
        BOOL comma=FALSE;
        for (unsigned i=8; i<KNTWR_ARMY_TAIL_WORDS-4; i+=4) if (tail[i+1]) {
            sb_fmt(&b,"%s{\"va\": %u, \"units\": %u, \"sum_us\": %llu}",comma ? ", " : "",
                   tail[i],tail[i+1],((unsigned long long)tail[i+3]<<32)|tail[i+2]);
            comma=TRUE;
        }
        sb_fmt(&b,"], ");
        sb_fmt(&b,"\"target_max_rows\": %u, \"target_misses\": {",p[41]);
        const char *reasons[] = {"arguments","too_large","range","busy","cold","input","fp","context","dispatch"};
        for (unsigned i=0; i<_countof(reasons); ++i)
            sb_fmt(&b,"%s\"%s\": %u",i ? ", " : "",reasons[i],p[31+i]);
        sb_fmt(&b,"}, ");
        sb_fmt(&b, "\"targets\": {\"uses\": %u, \"fallbacks\": %u}, "
                   "\"indexed_search\": {\"uses\": %u, \"fallbacks\": %u}, \"dominant\": {",
               q[57], q[58],
               q[59], q[60]);
        const char *bands[]={"1_to_10ms","10ms_plus","100us_to_1ms"};
        for (unsigned bucket=0;bucket<_countof(bands);++bucket) {
            sb_fmt(&b,"%s\"%s\":[",bucket ? "," : "",bands[bucket]);
            const uint32_t *row=bucket==2 ? costs+18 : q+65+bucket*KNTWR_ARMY_DOMINANT_ROWS*KNTWR_ARMY_DOMINANT_STRIDE;
            for (unsigned i=0; i<KNTWR_ARMY_DOMINANT_ROWS && row[1]; ++i, row+=KNTWR_ARMY_DOMINANT_STRIDE)
                sb_fmt(&b, "%s{\"command_type_va\": %u, \"calls\": %u, \"sum_us\": %llu, \"solve_us\": %llu, \"men\": %u}",
                       i ? ", " : "", row[0], row[1], ((unsigned long long)row[3]<<32)|row[2],
                       ((unsigned long long)row[5]<<32)|row[4], row[6]);
            sb_fmt(&b, "]");
        }
        sb_fmt(&b, "}},\n");
    } else sb_fmt(&b, "  \"army_samples\": null,\n");
    if (r->have_status) {
        const uint32_t *regroup = r->last.army_regroup_words;
        sb_fmt(&b, "  \"army_regroup\": {\"invocations\": %lu, \"optimized_components\": %lu, \"native_components\": %lu, \"saturated\": %s},\n",
               (unsigned long)regroup[0], (unsigned long)regroup[1], (unsigned long)regroup[2], regroup[3] ? "true" : "false");
    } else sb_fmt(&b, "  \"army_regroup\": null,\n");
    sb_arena(&b, r);
    sb_overlay(&b, r);
    sb_mounted_officer(&b, r);
    sb_anim_guard(&b, r);
    sb_drag_ladder(&b, r);
    sb_wounded(&b, r);
    sb_pool_busy(&b, r);
    sb_pool_tail(&b, r);
    sb_render_diagnostics(&b, r);
    sb_fmt(&b, "  \"cloth_stream_reuse\": {\"requested\":%s,\"have_status\":%s",
           r->opt.mask & KNTWR_CLOTH_STREAM_REUSE ? "true" : "false", r->have_status ? "true" : "false");
    if (r->have_status) {
        const uint32_t *w = r->last.cloth_stream_words;
        sb_fmt(&b, ",\"version\":%u,\"installed\":%s,\"renderers\":%u,\"cloth_calls\":%u,\"reused_uploads\":%u,"
               "\"native_fill_requests\":%u,\"unsupported_calls\":%u,\"invalidated_renderers\":%u,"
               "\"failures\":%u,\"bytes_avoided\":%I64u,\"last_refusal\":%u",
               w[0], w[1] ? "true" : "false", w[2], w[3], w[4], w[5], w[6], w[7], w[8],
               ((uint64_t)w[10] << 32) | w[9], w[11]);
    } else sb_fmt(&b, ",\"installed\":null");
    sb_fmt(&b, "},\n");
    sb_fmt(&b, "  \"effect_erase\": {\"requested\":%s,\"have_status\":%s",
           r->opt.mask & KNTWR_EFFECT_ERASE ? "true" : "false", r->have_status ? "true" : "false");
    if (r->have_status) {
        const uint32_t *w = r->last.effect_erase_words;
        sb_fmt(&b, ",\"version\":%u,\"installed\":%s,\"large_attempts\":%u,\"uses\":%u,"
               "\"refusals\":%u,\"shifted_words\":%I64u,\"last_refusal\":%u",
               w[0], w[1] ? "true" : "false", w[2], w[3], w[4], ((uint64_t)w[6] << 32) | w[5], w[7]);
    } else sb_fmt(&b, ",\"installed\":null");
    sb_fmt(&b, "},\n");
    sb_fmt(&b, "  \"effect_compact\": {\"requested\":%s,\"have_status\":%s",
           r->opt.mask & KNTWR_EFFECT_COMPACT ? "true" : "false", r->have_status ? "true" : "false");
    if (r->have_status) {
        const uint32_t *w = r->last.effect_compact_words;
        sb_fmt(&b, ",\"version\":%u,\"installed\":%s,\"scopes\":%u,\"uses\":%u,\"logical_erases\":%u,"
               "\"bypassed_words\":%I64u,\"materialized_words\":%I64u,\"normalizations\":%u,"
               "\"native_fallbacks\":%u,\"unknown_owners\":%u,\"busy_stops\":%u,\"failures\":%u,\"last_refusal\":%u",
               w[0], w[1] ? "true" : "false", w[2], w[3], w[4], status_u64(w + 5), status_u64(w + 7),
               w[9], w[10], w[11], w[12], w[13], w[14]);
    } else sb_fmt(&b, ",\"installed\":null");
    sb_fmt(&b, "},\n");
    sb_fmt(&b, "  \"far_cull\": {\"requested\":%s,\"have_status\":%s",
           r->opt.mask & KNTWR_FAR_CULL ? "true" : "false", r->have_status ? "true" : "false");
    if (r->have_status) {
        const uint32_t *w = r->last.far_cull_words;
        sb_fmt(&b, ",\"version\":%u,\"installed\":%s,\"checks\":%I64u,\"culled\":%I64u,"
               "\"restored\":%u,\"stock_hidden\":%u,\"state_resets\":%u,\"refusals\":%u,"
               "\"failures\":%u,\"last_refusal\":%u",
               w[0], w[1] ? "true" : "false", status_u64(w + 2), status_u64(w + 4),
               w[6], w[7], w[8], w[9], w[10], w[11]);
    } else sb_fmt(&b, ",\"installed\":null");
    sb_fmt(&b, "},\n");
    sb_fmt(&b, "  \"impostor_stream_reuse\": {\"requested\":%s,\"have_status\":%s",
           r->opt.mask & KNTWR_IMPOSTOR_STREAM_REUSE ? "true" : "false", r->have_status ? "true" : "false");
    if (r->have_status) {
        const uint32_t *w = r->last.impostor_stream_words;
        sb_fmt(&b, ",\"version\":%u,\"installed\":%s,\"renderers\":%u,\"calls\":%u,\"reused_uploads\":%u,"
               "\"native_fill_requests\":%u,\"unsupported_calls\":%u,\"invalidated_renderers\":%u,"
               "\"failures\":%u,\"bytes_avoided\":%I64u,\"last_refusal\":%u,\"discards\":%u,"
               "\"overlaps\":%u,\"unknown_writers\":%u,\"source_invalidations\":%u",
               w[0], w[1] ? "true" : "false", w[2], w[3], w[4], w[5], w[6], w[7], w[8],
               ((uint64_t)w[10] << 32) | w[9], w[11], w[12], w[13], w[14], w[15]);
    } else sb_fmt(&b, ",\"installed\":null");
    sb_fmt(&b, "},\n");
    sb_fmt(&b, "  \"actor_frame\": {\"requested\":%s,\"have_status\":%s",
           r->opt.mask & KNTWR_ACTOR_FRAME ? "true" : "false", r->have_status ? "true" : "false");
    if (r->have_status) {
        const uint32_t *w = r->last.actor_frame_words;
        sb_fmt(&b, ",\"version\":%u,\"installed\":%s,\"installed_mask\":%u,\"publication_uses\":%u,"
               "\"publication_fallbacks\":%u,\"rope_uses\":%u,\"rope_fallbacks\":%u,\"failures\":%u,\"last_refusal\":%u",
               w[0], w[1] == 3 ? "true" : "false", w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
    } else sb_fmt(&b, ",\"installed\":null");
    sb_fmt(&b, "},\n");
    if ((r->opt.mask & KNTWR_SOLDIER_TAIL) && r->have_status) {
        const uint32_t *tail = r->last.soldier_tail_words;
        const uint32_t *two = tail + KNTWR_SOLDIER_TAIL_MODE_WORDS;
#define KNTWR_TAIL_NAME(name) #name,
        static const char *reasons[] = { KNTWR_SOLDIER_TAIL_REASONS(KNTWR_TAIL_NAME) };
#undef KNTWR_TAIL_NAME
        sb_fmt(&b, "  \"soldier_tail\": {\"stages\":%I64u,\"admitted\":%I64u,\"idle_abandoned\":%I64u,\"rejected\":{",
               status_u64(tail) + status_u64(two), status_u64(two + 4),
               status_u64(tail + KNTWR_SOLDIER_TAIL_REJECT_BASE + 2*KNTWR_TAIL_idle_rng));
        const uint32_t *heavy = r->last.soldier_heavy_words;
        const uint32_t *watcher = r->last.soldier_watcher_words;
        for (unsigned i = 0; i < _countof(reasons); ++i) {
            const uint32_t *count = i < KNTWR_SOLDIER_TAIL_BASE_REASONS ? tail + KNTWR_SOLDIER_TAIL_REJECT_BASE + 2*i :
                i < KNTWR_SOLDIER_HEAVY_REASONS ? heavy + KNTWR_SOLDIER_EXTRA_REJECT_BASE + 2*(i - KNTWR_SOLDIER_TAIL_BASE_REASONS) :
                watcher + KNTWR_SOLDIER_WATCHER_STRIDE*(i - KNTWR_SOLDIER_HEAVY_REASONS);
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", reasons[i], status_u64(count));
        }
        LARGE_INTEGER frequency;
        QueryPerformanceFrequency(&frequency);
        const uint64_t hz = frequency.QuadPart;
        sb_fmt(&b, "},\"heavy\":{\"stages\":%I64u,\"admitted\":%I64u,\"phase_c_us\":%I64u,\"rejected\":{",
               status_u64(heavy), status_u64(heavy + 2), tail_us(heavy + 4, hz));
        for (unsigned i = 0; i < _countof(reasons); ++i) {
            const uint32_t *count = i < KNTWR_SOLDIER_HEAVY_REASONS ? heavy + KNTWR_SOLDIER_HEAVY_REJECT_BASE + 2*i :
                watcher + KNTWR_SOLDIER_WATCHER_STRIDE*(i - KNTWR_SOLDIER_HEAVY_REASONS) + 2;
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", reasons[i], status_u64(count));
        }
        for (unsigned light = 0; light < 2; ++light) {
            const uint32_t *serial = heavy + (light ? KNTWR_SOLDIER_LIGHT_SERIAL_BASE : KNTWR_SOLDIER_HEAVY_SERIAL_BASE);
            sb_fmt(&b, light ? ",\"light\":{\"serial\":{" : "},\"serial\":{");
            for (unsigned i = 0; i < _countof(reasons); ++i) {
                const uint32_t *sample = i < KNTWR_SOLDIER_HEAVY_REASONS ? serial + 4*i :
                    watcher + KNTWR_SOLDIER_WATCHER_STRIDE*(i - KNTWR_SOLDIER_HEAVY_REASONS) + 4 + 4*light;
                sb_fmt(&b, "%s\"%s\":{\"samples\":%I64u,\"us\":%I64u}", i ? "," : "", reasons[i],
                       status_u64(sample), tail_us(sample + 2, hz));
            }
            sb_fmt(&b, "}}");
        }
        sb_fmt(&b, ",\"phase\":");
        sb_fmt(&b, "{\"stages\":%I64u,\"stage_us\":%I64u,\"admitted\":%I64u,\"phase_a_us\":%I64u,"
                   "\"duplicate_check_us\":%I64u,\"phase_b_us\":%I64u,\"phase_c_us\":%I64u}",
               status_u64(two), tail_us(two + 2, hz), status_u64(two + 4), tail_us(two + 6, hz),
               tail_us(two + 8, hz), tail_us(two + 10, hz), tail_us(two + 12, hz));
        sb_fmt(&b, "},\n");
        const uint32_t *node_words = r->last.soldier_node_words;
        const uint32_t *worker = r->last.soldier_watcher_words + KNTWR_SOLDIER_WORKER_BASE;
        sb_fmt(&b, "  \"soldier_search_workers\": {\"uses\":%I64u,\"fallbacks\":%I64u},\n",
               status_u64(worker), status_u64(worker + 2));
        sb_fmt(&b, "  \"soldier_span_cache\": {\"uses\":%I64u,\"fallbacks\":%I64u},\n",
               status_u64(worker + 4), status_u64(worker + 6));
#define KNTWR_SERIAL_NAME(name) #name,
        static const char *linked_names[] = { KNTWR_SOLDIER_LINKED_FIELDS(KNTWR_SERIAL_NAME) };
        static const char *after_names[] = { KNTWR_SOLDIER_AFTER_SEARCH_PARTS(KNTWR_SERIAL_NAME) };
        static const char *commit_names[] = { KNTWR_SOLDIER_COMMIT_FIELDS(KNTWR_SERIAL_NAME) };
#undef KNTWR_SERIAL_NAME
        const uint32_t *linked = r->last.soldier_watcher_words + KNTWR_SOLDIER_LINKED_BASE;
        sb_fmt(&b, "  \"soldier_linked_begin\": {");
        for (unsigned row = 0; row < 3; ++row) {
            if (row) sb_fmt(&b, ",\"%s\":{", row == 1 ? "heavy" : "last");
            for (unsigned i = 0; i < _countof(linked_names); ++i, linked += 2)
                sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", linked_names[i], status_u64(linked));
            if (row) sb_fmt(&b, "}");
        }
        sb_fmt(&b, "},\n");
        const uint32_t *after = r->last.soldier_watcher_words + KNTWR_SOLDIER_AFTER_SEARCH_BASE;
        LARGE_INTEGER after_hz;
        QueryPerformanceFrequency(&after_hz);
        sb_fmt(&b, "  \"soldier_after_search\": {\"uses\":%I64u,\"fallbacks\":%I64u", status_u64(after), status_u64(after + 2));
        for (unsigned i = 0; i < _countof(after_names); ++i) {
            const uint32_t *part = after + 4 + 6*i;
            sb_fmt(&b, ",\"%s\":{\"samples\":%I64u,\"us\":%I64u,\"items\":%I64u}",
                   after_names[i], status_u64(part), tail_us(part + 2, after_hz.QuadPart), status_u64(part + 4));
        }
        sb_fmt(&b, "},\n");
        const uint32_t *commit = r->last.soldier_watcher_words + KNTWR_SOLDIER_COMMIT_BASE;
        sb_fmt(&b, "  \"soldier_commit\": {");
        for (unsigned i = 0; i < _countof(commit_names); ++i, commit += 2) {
            const BOOL timed = i == KNTWR_COMMIT_linked_validate_us || i == KNTWR_COMMIT_linked_transaction_us ||
                               i == KNTWR_COMMIT_before_node_us || i == KNTWR_COMMIT_after_node_us ||
                               (i >= KNTWR_COMMIT_tracker_us && i <= KNTWR_COMMIT_roster_us) ||
                               (i >= KNTWR_COMMIT_class_us && i <= KNTWR_COMMIT_class_other_us);
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", commit_names[i], timed ? tail_us(commit, after_hz.QuadPart) : status_u64(commit));
        }
        sb_fmt(&b, "},\n");
#define KNTWR_BATCH_NAME(name) #name,
        static const char *batch_names[] = { KNTWR_SOLDIER_BATCH_FIELDS(KNTWR_BATCH_NAME) };
#undef KNTWR_BATCH_NAME
        sb_fmt(&b, "  \"soldier_batch\": {");
        for (unsigned h = 0; h < 2; ++h) {
            const uint32_t *row = r->last.soldier_batch_words + 2*h*KNTWR_BATCH_COUNT;
            sb_fmt(&b, "%s\"%s\":{", h ? "," : "", h ? "heavy" : "light");
            for (unsigned i = 0; i < _countof(batch_names); ++i, row += 2)
                sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", batch_names[i],
                       i < KNTWR_BATCH_a_wall_us || i >= KNTWR_BATCH_cpu_stages ? status_u64(row) :
                       i >= KNTWR_BATCH_a_cpu_us ? status_u64(row) / 10 : tail_us(row, after_hz.QuadPart));
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, "},\n");
#define KNTWR_COMPACT_NAME(name) #name,
        static const char *compact_names[] = { KNTWR_SOLDIER_COMPACT_FIELDS(KNTWR_COMPACT_NAME) };
#undef KNTWR_COMPACT_NAME
        sb_fmt(&b, "  \"soldier_compact\": {");
        for (unsigned i = 0; i < _countof(compact_names); ++i)
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", compact_names[i], status_u64(r->last.soldier_compact_words + 2*i));
        sb_fmt(&b, "},\n");
#define KNTWR_MELEE_NAME(name) #name,
        static const char *melee_names[] = { KNTWR_SOLDIER_MELEE_FIELDS(KNTWR_MELEE_NAME) };
#undef KNTWR_MELEE_NAME
        sb_fmt(&b, "  \"soldier_melee\": {");
        for (unsigned i = 0; i < _countof(melee_names); ++i)
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", melee_names[i], status_u64(r->last.soldier_melee_words + 2*i));
        sb_fmt(&b, "},\n");
#define KNTWR_PATH_NAME(name) #name,
        static const char *path_names[] = { KNTWR_SOLDIER_PATH_FIELDS(KNTWR_PATH_NAME) };
#undef KNTWR_PATH_NAME
        sb_fmt(&b, "  \"soldier_paths\": {");
        for (unsigned h = 0; h < 2; ++h) {
            const uint32_t *row = r->last.soldier_path_words + 2*h*KNTWR_PATH_COUNT;
            sb_fmt(&b, "%s\"%s\":{", h ? "," : "", h ? "heavy" : "light");
            for (unsigned i = 0; i < _countof(path_names); ++i, row += 2)
                sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", path_names[i],
                       i >= KNTWR_PATH_watch_melee_us && i <= KNTWR_PATH_watch_other_us ?
                       tail_us(row, after_hz.QuadPart) : status_u64(row));
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, "},\n");
#define KNTWR_BURST_NAME(name) #name,
        static const char *burst_names[] = { KNTWR_SOLDIER_BURST_FIELDS(KNTWR_BURST_NAME) };
        static const char *stage_names[] = { KNTWR_SOLDIER_WORST_FIELDS(KNTWR_BURST_NAME) };
        static const char *window_names[] = { KNTWR_SOLDIER_WINDOW_FIELDS(KNTWR_BURST_NAME) };
        static const char *ordered_names[] = { KNTWR_SOLDIER_ORDERED_FIELDS(KNTWR_BURST_NAME) };
#undef KNTWR_BURST_NAME
        const uint32_t *window = r->last.soldier_window_words;
        static const char *ranges[] = {"0-1001","1002-2501","2502-4001","4002+"};
        sb_fmt(&b, "  \"soldier_windows\": {");
        for (unsigned row = 0; row < _countof(ranges); ++row) {
            sb_fmt(&b, "%s\"%s\":{", row ? "," : "", ranges[row]);
            for (unsigned i = 0; i < _countof(window_names); ++i, window += 2)
                sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", window_names[i], status_u64(window));
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, "},\n");
        sb_fmt(&b, "  \"soldier_ordered\": {");
        for (unsigned row = 0; row < _countof(ranges); ++row) {
            sb_fmt(&b, "%s\"%s\":{", row ? "," : "", ranges[row]);
            const uint32_t *ordered = r->last.soldier_ordered_words + 4 * (row * KNTWR_ORDERED_COUNT + KNTWR_ORDERED_active_uses);
            for (unsigned i = KNTWR_ORDERED_active_uses; i < _countof(ordered_names); ++i, ordered += 4)
                sb_fmt(&b, "%s\"%s\":{\"steps\":%I64u,\"us\":%I64u}", i == KNTWR_ORDERED_active_uses ? "" : ",", ordered_names[i],
                       status_u64(ordered), status_u64(ordered + 2));
            const uint32_t *recovery = r->last.soldier_recovery_words + 4*row;
            sb_fmt(&b, ",\"lost_uses\":%u,\"lost_fallbacks\":%u,\"release_uses\":%u,\"release_fallbacks\":%u}",
                   recovery[0], recovery[1], recovery[2], recovery[3]);
        }
        sb_fmt(&b, "},\n");
#define KNTWR_GATE_NAME(name) #name,
        static const char *gate_names[] = { KNTWR_SOLDIER_GATE_FIELDS(KNTWR_GATE_NAME) };
#undef KNTWR_GATE_NAME
        const uint32_t *gate = r->last.soldier_gate_words;
        sb_fmt(&b, "  \"soldier_gates\": {");
        for (unsigned row = 0; row < _countof(ranges); ++row) {
            sb_fmt(&b, "%s\"%s\":{", row ? "," : "", ranges[row]);
            for (unsigned i = 0; i < _countof(gate_names); ++i, gate += 4)
                sb_fmt(&b, "%s\"%s\":{\"steps\":%I64u,\"us\":%I64u}", i ? "," : "", gate_names[i],
                       status_u64(gate), status_u64(gate + 2));
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, "},\n");
#define KNTWR_DETAIL_NAME(name) #name,
        static const char *detail_names[] = { KNTWR_SOLDIER_DETAIL_FIELDS(KNTWR_DETAIL_NAME) };
#undef KNTWR_DETAIL_NAME
        const uint32_t *links = r->last.soldier_link_words;
        sb_fmt(&b, "  \"soldier_links\": {\"link_uses\":%I64u,\"link_fallbacks\":%I64u},\n",
               status_u64(links), status_u64(links+2));
        const uint32_t *rows = r->last.soldier_row_words;
        sb_fmt(&b, "  \"soldier_rows\": {\"inline_rows\":%u,\"split_rows\":%u,\"callbacks\":%u,\"searches\":%u,"
                   "\"move_uses\":%u,\"move_fallbacks\":%u,\"terminal_uses\":%u,\"terminal_fallbacks\":%u},\n",
               rows[0],rows[1],rows[2],rows[3],rows[4],rows[5],rows[6],rows[7]);
        const uint32_t *detail = r->last.soldier_detail_words;
        sb_fmt(&b, "  \"soldier_detail\": {");
        for (unsigned row=0; row<_countof(ranges); ++row) {
            sb_fmt(&b, "%s\"%s\":{", row ? "," : "", ranges[row]);
            for (unsigned i=0; i<_countof(detail_names); ++i, detail+=4)
                sb_fmt(&b, "%s\"%s\":{\"steps\":%I64u,\"us\":%I64u}", i ? "," : "", detail_names[i],
                       status_u64(detail), status_u64(detail+2));
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, "},\n");
        const uint32_t *burst = r->last.soldier_burst_words;
        sb_fmt(&b, "  \"soldier_bursts\": {");
        for (unsigned heavyRow = 0; heavyRow < 2; ++heavyRow) {
            sb_fmt(&b, "%s\"%s\":{", heavyRow ? "," : "", heavyRow ? "heavy" : "light");
            for (unsigned i = 0; i < _countof(burst_names); ++i, burst += 2)
                sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", burst_names[i], status_u64(burst));
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, ",\"worst\":[");
        for (unsigned n = 0; n < KNTWR_SOLDIER_WORST_ROWS && burst[KNTWR_WORST_ordinal]; ++n) {
            sb_fmt(&b, "%s{", n ? "," : "");
            for (unsigned i = 0; i < _countof(stage_names); ++i)
                sb_fmt(&b, "%s\"%s\":%u", i ? "," : "", stage_names[i], *burst++);
            sb_fmt(&b, ",\"classes\":{");
            for (unsigned i = 0; i < _countof(reasons); ++i, burst += 2)
                sb_fmt(&b, "%s\"%s\":{\"steps\":%u,\"us\":%u}", i ? "," : "", reasons[i], burst[0], burst[1]);
            sb_fmt(&b, "},\"work\":{");
            for (unsigned i = 0; i < _countof(burst_names); ++i)
                sb_fmt(&b, "%s\"%s\":%u", i ? "," : "", burst_names[i], *burst++);
            sb_fmt(&b, "}}");
        }
        sb_fmt(&b, "]},\n");
        sb_fmt(&b, "  \"soldier_node_1333e3c\": {\"uses\":%I64u,\"fallbacks\":%I64u",
               status_u64(node_words), status_u64(node_words + 2));
        sb_fmt(&b, "},\n");
    }
    if (r->have_status && attribution_enabled(r)) {
#define KNTWR_REMAINDER_LABEL(name) #name,
        static const char *const parts[] = { KNTWR_TICK_REMAINDER_ITEMS(KNTWR_REMAINDER_LABEL) };
#undef KNTWR_REMAINDER_LABEL
        LARGE_INTEGER hz;
        QueryPerformanceFrequency(&hz);
        sb_fmt(&b, "  \"tick_remainder\": {");
        for (unsigned i = 0; i < _countof(parts); ++i) {
            const uint32_t *row = r->last.tick_remainder_words + 6*i;
            sb_fmt(&b, "%s\"%s\":{\"calls\":%I64u,\"sum_us\":%I64u,\"max_us\":%I64u}", i ? "," : "",
                   parts[i], status_u64(row), tail_us(row + 2, hz.QuadPart), tail_us(row + 4, hz.QuadPart));
        }
        sb_fmt(&b, "},\n");
    } else sb_fmt(&b, "  \"tick_remainder\": null,\n");
    if (r->have_status) {
#define KNTWR_AVOID_LABEL(name) #name,
        static const char *const counters[] = { KNTWR_AVOIDANCE_COUNTERS(KNTWR_AVOID_LABEL) };
        static const char *const phases[] = { KNTWR_AVOIDANCE_PHASES(KNTWR_AVOID_LABEL) };
        static const char *const reasons[] = { KNTWR_AVOIDANCE_REFUSALS(KNTWR_AVOID_LABEL) };
#undef KNTWR_AVOID_LABEL
        LARGE_INTEGER hz;
        QueryPerformanceFrequency(&hz);
        const uint32_t *row = r->last.avoidance_words;
        sb_fmt(&b, "  \"avoidance\": {");
        for (unsigned i = 0; i < _countof(counters); ++i, row += 2)
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", counters[i], status_u64(row));
        for (unsigned i = 0; i < _countof(phases); ++i, row += 12)
            sb_fmt(&b, ",\"%s\":{\"calls\":%I64u,\"sum_us\":%I64u,\"max_us\":%I64u,\"items\":%I64u,"
                       "\"max_items\":%I64u,\"items_at_peak\":%I64u}", phases[i], status_u64(row),
                   tail_us(row + 2, hz.QuadPart), tail_us(row + 4, hz.QuadPart),
                   status_u64(row + 6), status_u64(row + 8), status_u64(row + 10));
        static const char *const tracker_keys[] = {"uses", "fallbacks", "hosts", "worker_rows", "owner_rows", "unit_pairs", "growth_stops"};
        sb_fmt(&b, ",\"trackers\":{");
        for (unsigned i = 0; i < _countof(tracker_keys); ++i)
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", tracker_keys[i], status_u64(r->last.avoidance_tracker_words + 2*i));
        sb_fmt(&b, "}");
        static const char *const group_keys[] = {"uses","fallbacks","prepared","combat_uses","combat_fallbacks","combat_skipped","combat_serial"};
        row = r->last.group_words;
        sb_fmt(&b, ",\"groups\":{");
        for (unsigned i=0;i<_countof(group_keys);++i, row+=2) sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", group_keys[i],status_u64(row));
        sb_fmt(&b, ",\"windows\":[");
        for (unsigned i=0;i<3;++i) {
            sb_fmt(&b, "%s{\"first_tick\":%u", i ? "," : "", 1002+1500*i);
            for (unsigned j=0;j<2;++j,row+=10)
                sb_fmt(&b, ",\"%s\":{\"calls\":%I64u,\"sum_us\":%I64u,\"pairs\":%I64u,\"groups\":%I64u,\"active_us\":%I64u}",
                       j?"model_cc":"model_c8",status_u64(row),tail_us(row+2,hz.QuadPart),status_u64(row+4),status_u64(row+6),tail_us(row+8,hz.QuadPart));
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, "]}");
        row=r->last.contact_batch_words+9;
        sb_fmt(&b, ",\"combat_visits\":{\"uses\":%u,\"fallbacks\":%u,\"active_units\":%u,\"visits\":%u,\"repeated\":%u,\"original\":%u}",
               row[0],row[1],row[2],row[3],row[4],row[5]);
        row = r->last.avoidance_refusal_words;
        sb_fmt(&b, ",\"refusals\":{");
        for (unsigned i = 0; i < _countof(reasons); ++i, row += 2)
            sb_fmt(&b, "%s\"%s\":%I64u", i ? "," : "", reasons[i], status_u64(row));
        sb_fmt(&b, "},\"fallback_sum_us\":%I64u,\"fallback_max_us\":%I64u},\n",
               tail_us(row, hz.QuadPart), tail_us(row + 2, hz.QuadPart));
    } else sb_fmt(&b, "  \"avoidance\": null,\n");
    if (r->have_status) {
        unsigned memory_index;
        sb_fmt(&b, "  \"memory\": {\"metrics\": {");
        for (memory_index = 0; memory_index < KNTWR_MEMORY_WORDS; ++memory_index)
            sb_fmt(&b, "%s\"%s\": %lu", memory_index ? ", " : "", k_memory_metrics[memory_index],
                   (unsigned long)r->last.memory_words[memory_index]);
        sb_fmt(&b, "}},\n");
    } else sb_fmt(&b, "  \"memory\": null,\n");
    if (r->have_status) {
        unsigned ai_index;
        sb_fmt(&b, "  \"ai_completion\": {\"metrics\": {");
        for (ai_index=0;ai_index<KNTWR_AI_COMPLETION_WORDS;++ai_index)
            sb_fmt(&b, "%s\"%s\": %lu",ai_index ? ", " : "",k_ai_completion_metrics[ai_index],
                   (unsigned long)r->last.ai_completion_words[ai_index]);
        sb_fmt(&b, "}},\n");
    } else sb_fmt(&b, "  \"ai_completion\": null,\n");
    if (r->have_status) {
        static const char *const names[KNTWR_PLANNER_TAIL_STRIDE] = {"tick","residual_us","army_us","units_us","ai_us","roster_us",
            "controller_us","planner_us","objective_us","rosters","controllers","planners","objectives","inline_calls",
            "worker_calls","think_us","barrier_us","walks","gathers"};
        const uint32_t *planner = r->last.planner_tail_words;
        sb_fmt(&b, "  \"ai_planner_inline\": {\"worst\":[");
        planner+=4;
        for (unsigned n=0;n<KNTWR_PLANNER_TAIL_ROWS && planner[1];++n,planner+=KNTWR_PLANNER_TAIL_STRIDE) {
            sb_fmt(&b, "%s{",n ? "," : "");
            for (unsigned k=0;k<KNTWR_PLANNER_TAIL_STRIDE;++k) sb_fmt(&b, "%s\"%s\":%u",k ? "," : "",names[k],planner[k]);
            sb_fmt(&b, "}");
        }
        sb_fmt(&b, "]},\n");
    } else sb_fmt(&b, "  \"ai_planner_inline\": null,\n");
    if (r->have_status && (r->cfg.ai_ctrl_flags & KNTWR_AI_CTRL_HISTOGRAM)) {
        unsigned ctrl_index;
        sb_fmt(&b, "  \"ai_ctrl\": {\"flags\": %lu", (unsigned long)r->cfg.ai_ctrl_flags);
        for (ctrl_index = 0; ctrl_index < 16; ++ctrl_index)
            sb_fmt(&b, ", \"%s\": %lu", k_ai_ctrl_reuse_metrics[ctrl_index], (unsigned long)r->last.ai_ctrl_reuse_words[ctrl_index]);
        sb_fmt(&b, "},\n");
    } else sb_fmt(&b, "  \"ai_ctrl\": null,\n");
    if (r->have_status && ai_ctrl_geometry_measured(&r->last, r->cfg.ai_ctrl_flags)) {
        unsigned i;
        sb_fmt(&b, "  \"ai_ctrl_geometry\": {");
        for (i = 0; i < KNTWR_AI_CTRL_GEOMETRY_WORDS; ++i)
            sb_fmt(&b, "%s\"%s\": %lu", i ? ", " : "", k_ai_ctrl_geometry_metrics[i], (unsigned long)r->last.ai_ctrl_geometry_words[i]);
        sb_fmt(&b, "},\n");
    } else sb_fmt(&b, "  \"ai_ctrl_geometry\": null,\n");
    if (r->have_status && (r->cfg.ai_ctrl_flags & KNTWR_AI_CTRL_HISTOGRAM)) {
        const uint32_t *w = r->last.ai_ctrl_score_words;
        sb_fmt(&b, "  \"ai_ctrl_score\": {\"enabled\": %s, \"uses\": %lu, \"fallbacks\": %lu},\n",
               w[0] ? "true" : "false", (unsigned long)w[1], (unsigned long)w[2]);
    } else sb_fmt(&b, "  \"ai_ctrl_score\": null,\n");
    if (r->have_status && (r->cfg.ai_ctrl_flags & KNTWR_AI_CTRL_HISTOGRAM)) {
        const uint32_t *terms = r->last.ai_score_terms_words;
        const uint32_t *ranges = r->last.contact_batch_words+5;
        sb_fmt(&b, "  \"ai_score_range\": {\"enabled\":%s,\"uses\":%u,\"fallbacks\":%u,\"shared_rosters\":%u,\"cold_rosters\":%u},\n",
               r->last.ai_ctrl_score_words[0] ? "true" : "false",
               ranges[0],ranges[1],ranges[2],ranges[3]);
        sb_fmt(&b, "  \"ai_score_terms\": {\"enabled\":%s,\"uses\":%u,\"fallbacks\":%u},\n",
               r->last.ai_ctrl_score_words[0] ? "true" : "false", terms[0],terms[1]);
        const uint32_t *run = r->last.ai_score_run_words;
        sb_fmt(&b, "  \"ai_score_run\": {\"enabled\":%s,\"uses\":%u,\"fallbacks\":%u},\n",
               r->last.ai_ctrl_score_words[0] ? "true" : "false", run[0],run[1]);
    } else sb_fmt(&b, "  \"ai_score_run\": null,\n  \"ai_score_terms\": null,\n  \"ai_score_range\": null,\n");
    if (r->have_status && (r->cfg.ai_ctrl_flags & KNTWR_AI_CLAIM_ONCE)) {
        const uint32_t *cw = r->last.ai_ctrl_reuse_words;
        sb_fmt(&b, "  \"ai_claim_once\": {\"mode\": \"once\", \"calls\": %lu, \"entries\": %lu, \"masked_recomputes\": %lu, \"calls_masked\": %lu, \"refused_state\": %lu, "
                   "\"refused_other\": %lu, \"max_entries\": %lu, \"no_final_tail\": %lu, \"hashed_calls\": %lu, \"hash\": %lu},\n",
               (unsigned long)cw[24], (unsigned long)cw[25], (unsigned long)cw[26],
               (unsigned long)cw[27], (unsigned long)cw[28], (unsigned long)cw[29], (unsigned long)(cw[30] & 0xFFu), (unsigned long)((cw[30] >> 8) & 0xFFu),
               (unsigned long)(cw[30] >> 16), (unsigned long)cw[31]);
    } else sb_fmt(&b, "  \"ai_claim_once\": null,\n");
    if (r->have_status && (r->cfg.ai_ctrl_flags & KNTWR_AI_TARGET_CULL)) {
        const uint32_t *tw = r->last.ai_ctrl_reuse_words + 16;
        unsigned cull_index;
        sb_fmt(&b, "  \"brain_target_cull\": {\"mode\": \"live\"");
        for (cull_index = 0; cull_index < 3; ++cull_index)
            sb_fmt(&b, ", \"%s\": %lu", k_brain_target_cull_metrics[cull_index], (unsigned long)tw[cull_index]);
        sb_fmt(&b, ", \"flag_searches\": %lu", (unsigned long)(tw[3] >> 24));
        sb_fmt(&b, ", \"culled\": %lu, \"culled_share\": ", (unsigned long)(tw[1] > tw[2] ? tw[1] - tw[2] : 0u));
        sb_ratio(&b, tw[1] > tw[2] ? tw[1] - tw[2] : 0u, tw[1]);
        sb_fmt(&b, ", \"candidates_per_loop\": ");
        sb_ratio(&b, tw[1], tw[0]);
        sb_fmt(&b, "},\n");
    } else sb_fmt(&b, "  \"brain_target_cull\": null,\n");
    if (r->have_status && (r->cfg.ai_prepass_flags & KNTWR_AI_POLY)) {
        unsigned poly_index;
        sb_fmt(&b, "  \"ai_poly\": {\"flags\": %lu", (unsigned long)r->cfg.ai_prepass_flags);
        for (poly_index = 0; poly_index < KNTWR_AI_POLY_WORDS; ++poly_index)
            if (poly_index < 8 || poly_index == 25 || (attribution_enabled(r) && poly_index > 11))
                sb_fmt(&b, ", \"%s\": %lu", k_ai_poly_metrics[poly_index], (unsigned long)r->last.ai_prepass_words[poly_index]);
        sb_fmt(&b, "},\n");
    } else sb_fmt(&b, "  \"ai_poly\": null,\n");
    if (r->have_status && (r->cfg.ai_prepass_flags & KNTWR_AI_RECORD_TEST)) {
        unsigned rt_index;
        const uint32_t *rt = r->last.ai_prepass_words + KNTWR_AI_POLY_WORDS;
        sb_fmt(&b, "  \"ai_record_test\": {\"flags\": %lu, \"mode_name\": \"%s\"",
               (unsigned long)r->cfg.ai_prepass_flags, rt[1] == 2 ? "live" : "off");
        if (attribution_enabled(r))
            sb_fmt(&b, ", \"served_fast_us\": %.1f", rt[23] ? (double)rt[18] * 1024.0 / (double)rt[23] : 0.0);
        for (rt_index = 0; rt_index < KNTWR_AI_RECORD_TEST_WORDS; ++rt_index)
            if (rt_index < 2 || (rt_index >= 4 && rt_index <= 10) ||
                (attribution_enabled(r) && (rt_index < 4 || rt_index > 14)))
                sb_fmt(&b, ", \"%s\": %lu", k_ai_record_test_metrics[rt_index], (unsigned long)rt[rt_index]);
        sb_fmt(&b, "},\n");
    } else sb_fmt(&b, "  \"ai_record_test\": null,\n");
    if (r->have_status) {
        const kntwr_status *s = &r->last;
        sb_put(&b, "  \"last_status\": {\n    \"phase\": ", 32);
        sb_wstr(&b, phase_name(s->phase));
        sb_fmt(&b,
               ",\n    \"sequence\": %lu,\n    \"requested_mask\": %lu,\n    \"active_mask\": %lu,\n    \"active\": ",
               (unsigned long)s->sequence, (unsigned long)s->requested_mask, (unsigned long)s->active_mask);
        sb_mask(&b, s->active_mask);
        sb_fmt(&b,
               ",\n    \"error\": %lu,\n    \"error_detail\": %lu,\n    \"pid\": %lu,\n    \"image_base\": %lu,\n"
               "    \"root\": %lu,\n    \"model\": %lu,\n    \"generation\": %lu,\n    \"monitor_thread\": %lu,\n"
               "    \"workers\": %lu,\n    \"tick\": %lu,\n    \"collision_cache_hits\": %lu,\n"
               "    \"worker_chunks\": %lu,\n    \"storage_bytes\": %lu,\n    \"retained_bytes\": %lu,\n    \"probe\": %lu,\n",
               (unsigned long)s->error, (unsigned long)s->error_detail, (unsigned long)s->pid, (unsigned long)s->image_base,
               (unsigned long)s->root, (unsigned long)s->model, (unsigned long)s->generation, (unsigned long)s->monitor_thread,
               (unsigned long)s->workers, (unsigned long)s->tick,
               (unsigned long)s->collision_cache_hits, (unsigned long)s->worker_chunks,
               (unsigned long)s->storage_bytes, (unsigned long)s->retained_bytes, (unsigned long)s->probe);
        {
            sb_fmt(&b, "    ");
#define STATUS_ROW(field) sb_u32_array(&b, #field, s->field, _countof(s->field)); sb_fmt(&b, ",\n    ")
            STATUS_ROW(ai_completion_words);
            STATUS_ROW(tick_words);
            STATUS_ROW(sim_words);
            STATUS_ROW(planner_words);
            STATUS_ROW(planner_walk_words);
            STATUS_ROW(ai_words);
            STATUS_ROW(ai_extra_words);
            STATUS_ROW(crash_words);
            STATUS_ROW(ai_slice_words);
            STATUS_ROW(visual_words);
            STATUS_ROW(allocator_words);
            STATUS_ROW(ai_slice_site_words);
            STATUS_ROW(collision_words);
            STATUS_ROW(collide_words);
            STATUS_ROW(loco_words);
            STATUS_ROW(loco_grid_words);
            STATUS_ROW(loco_parallel_words);
            STATUS_ROW(loco_owned_words);
            STATUS_ROW(loco_owned_detail_words);
            STATUS_ROW(loco_owned_phase_words);
            STATUS_ROW(loco_owned_load_words);
            STATUS_ROW(loco_grid_v2_words);
            STATUS_ROW(collide_source_words);
            STATUS_ROW(memory_words);
            STATUS_ROW(collide_contact_words);
            STATUS_ROW(loco_cw_words);
            STATUS_ROW(loco_grid_build_words);
            STATUS_ROW(va_watch_words);
            STATUS_ROW(arena_words);
            STATUS_ROW(overlay_words);
#undef STATUS_ROW
            sb_u32_array(&b, "collide_phase_words", s->collide_phase_words, KNTWR_COLLIDE_PHASE_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "collide_effect_words", s->collide_effect_words, KNTWR_COLLIDE_EFFECT_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "collide_pipeline_words", s->collide_pipeline_words, KNTWR_COLLIDE_PIPELINE_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "collide_tail_words", s->collide_tail_words, KNTWR_COLLIDE_TAIL_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "collide_order_words", s->collide_order_words, KNTWR_COLLIDE_ORDER_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_batch_words", s->soldier_batch_words, KNTWR_SOLDIER_BATCH_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_compact_words", s->soldier_compact_words, KNTWR_SOLDIER_COMPACT_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_melee_words", s->soldier_melee_words, KNTWR_SOLDIER_MELEE_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_path_words", s->soldier_path_words, KNTWR_SOLDIER_PATH_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_burst_words", s->soldier_burst_words, KNTWR_SOLDIER_BURST_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_window_words", s->soldier_window_words, KNTWR_SOLDIER_WINDOW_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_ordered_words", s->soldier_ordered_words, KNTWR_SOLDIER_ORDERED_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_recovery_words", s->soldier_recovery_words, KNTWR_SOLDIER_RECOVERY_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_gate_words", s->soldier_gate_words, KNTWR_SOLDIER_GATE_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_detail_words", s->soldier_detail_words, 16u * KNTWR_DETAIL_COUNT);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_row_words", s->soldier_row_words, KNTWR_SOLDIER_ROW_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "soldier_link_words", s->soldier_link_words, KNTWR_SOLDIER_LINK_WORDS);
            sb_fmt(&b, ",\n    ");
            if (attribution_enabled(r)) {
                sb_u32_array(&b, "tick_remainder_words", s->tick_remainder_words, KNTWR_TICK_REMAINDER_WORDS);
                sb_fmt(&b, ",\n    ");
            }
            sb_u32_array(&b, "avoidance_words", s->avoidance_words, KNTWR_AVOIDANCE_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "avoidance_refusal_words", s->avoidance_refusal_words, KNTWR_AVOIDANCE_REFUSAL_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "avoidance_tracker_words", s->avoidance_tracker_words, KNTWR_AVOIDANCE_TRACKER_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "contact_batch_words", s->contact_batch_words, KNTWR_CONTACT_BATCH_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "collide_projection_words", s->collide_projection_words, KNTWR_COLLIDE_PROJECTION_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "collide_stall_words", s->collide_stall_words, KNTWR_COLLIDE_STALL_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "collide_worst_words", s->collide_worst_words, KNTWR_COLLIDE_WORST_WORDS);
            sb_fmt(&b, ",\n    ");
            sb_u32_array(&b, "planner_tail_words", s->planner_tail_words, KNTWR_PLANNER_TAIL_WORDS);
            if (r->opt.render_diagnostics) {
                sb_fmt(&b, ",\n    ");
                sb_u32_array(&b, "render_diagnostic_words", s->render_diagnostic_words, KNTWR_RENDER_DIAGNOSTIC_WORDS);
            }
            if (r->opt.mask & KNTWR_CLOTH_STREAM_REUSE) {
                sb_fmt(&b, ",\n    ");
                sb_u32_array(&b, "cloth_stream_words", s->cloth_stream_words, KNTWR_CLOTH_STREAM_WORDS);
            }
            if (r->opt.mask & KNTWR_EFFECT_ERASE) {
                sb_fmt(&b, ",\n    ");
                sb_u32_array(&b, "effect_erase_words", s->effect_erase_words, KNTWR_EFFECT_ERASE_WORDS);
            }
            if (r->opt.mask & KNTWR_IMPOSTOR_STREAM_REUSE) {
                sb_fmt(&b, ",\n    ");
                sb_u32_array(&b, "impostor_stream_words", s->impostor_stream_words, KNTWR_IMPOSTOR_STREAM_WORDS);
            }
            if (r->opt.mask & KNTWR_ACTOR_FRAME) {
                sb_fmt(&b, ",\n    ");
                sb_u32_array(&b, "actor_frame_words", s->actor_frame_words, KNTWR_ACTOR_FRAME_WORDS);
            }
            if (r->opt.mask & KNTWR_EFFECT_COMPACT) {
                sb_fmt(&b, ",\n    ");
                sb_u32_array(&b, "effect_compact_words", s->effect_compact_words, KNTWR_EFFECT_COMPACT_WORDS);
            }
            if (r->opt.mask & KNTWR_FAR_CULL) {
                sb_fmt(&b, ",\n    ");
                sb_u32_array(&b, "far_cull_words", s->far_cull_words, KNTWR_FAR_CULL_WORDS);
            }
            sb_fmt(&b, "\n  }");
        }
        sb_fmt(&b, "\n");
    } else {
        sb_put(&b, "  \"last_status\": null\n", 22);
    }
    sb_put(&b, "}\n", 2);
    if (b.oom) { errsay(L"receipt exceeds its serialization buffer.\n"); goto done; }
    _snwprintf_s(tmp, MAXP + 8, _TRUNCATE, L"%ls.tmp", r->opt.receipt);
    h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { win_fail(L"creating the receipt temp file", GetLastError()); goto done; }
    if (!WriteFile(h, b.p, (DWORD)b.len, &w, NULL) || w != b.len || !FlushFileBuffers(h)) {
        win_fail(L"writing the receipt", GetLastError());
        CloseHandle(h);
        DeleteFileW(tmp);
        goto done;
    }
    CloseHandle(h);
    /* Replacing the target needs DELETE access on it: a concurrent reader holding receipt.json open (tail/poller) makes
       MoveFileExW fail with a sharing violation even though the reader opened with full sharing. Transient by nature, so
       retry briefly instead of aborting the 1 Hz live-receipt loop (which would stop receipts for the rest of the run). */
    {
        int attempt;
        DWORD err = 0;
        for (attempt = 0; attempt < 20; ++attempt) {
            if (MoveFileExW(tmp, r->opt.receipt, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { ok = TRUE; break; }
            err = GetLastError();
            if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) break;
            Sleep(25);
        }
        if (!ok) {
            win_fail(L"publishing the receipt", err);
            DeleteFileW(tmp);
            goto done;
        }
    }
done:
    return ok;
}

/* Keep the most recent complete copy so a spontaneous game exit still has a
   bounded-age profile. Live copies are deliberately observational (see ABI). */
static BOOL read_profile(Run *r)
{
    kntwr_profile_status p;
    kntwr_profile_runtime_header runtime;
    kntwr_profile_runtime_header *stored;
    SIZE_T bytes, image_bytes;
    uint32_t phase, runtime_va;
    if (!(r->opt.mask & KNTWR_PROFILE)) return TRUE;
    if (!remote_read(r->proc, r->dll_base + r->dll.profile_rva, &p, sizeof p) ||
        p.abi != KNTWR_PROFILE_ABI || p.size != sizeof p ||
        p.bucket_bytes != KNTWR_PROFILE_BUCKET_BYTES || !p.bucket_count ||
        p.bucket_count > 0x10000000u / KNTWR_PROFILE_BUCKET_BYTES ||
        !p.hist_va || !p.tick_hist_va || !p.frames_hist_va)
        return FALSE;
    for (phase = 0; phase < KNTWR_PROFILE_MAIN_PHASES; ++phase)
        if (!KNTWR_PROFILE_PHASE_FIELD(&p, phase, hist_va)) return FALSE;
    bytes = (SIZE_T)p.bucket_count * sizeof(uint32_t);
    image_bytes = bytes * (3 + KNTWR_PROFILE_MAIN_PHASES);
    if ((uint64_t)p.hist_va + image_bytes + sizeof runtime > UINT32_MAX) return FALSE;
    runtime_va = p.hist_va + (uint32_t)image_bytes;
    if (!remote_read(r->proc, runtime_va, &runtime, sizeof runtime) ||
        runtime.magic != KNTWR_PROFILE_RUNTIME_MAGIC || runtime.version != KNTWR_PROFILE_RUNTIME_VERSION ||
        runtime.runtime_base != r->dll_base || !runtime.runtime_size || runtime.runtime_size > 0x10000000u ||
        runtime.bucket_bytes != KNTWR_PROFILE_BUCKET_BYTES ||
        !runtime.bucket_count ||
        runtime.bucket_count > (runtime.runtime_size + KNTWR_PROFILE_BUCKET_BYTES - 1) / KNTWR_PROFILE_BUCKET_BYTES ||
        (!(runtime.flags & 8u) && runtime.bucket_count != (runtime.runtime_size + KNTWR_PROFILE_BUCKET_BYTES - 1) / KNTWR_PROFILE_BUCKET_BYTES) ||
        runtime.histogram_count != KNTWR_PROFILE_RUNTIME_HISTOGRAMS ||
        runtime.pair_capacity != KNTWR_PROFILE_RUNTIME_PAIRS || runtime.wait_capacity != KNTWR_PROFILE_RUNTIME_WAITS ||
        runtime.bytes != KNTWR_PROFILE_RUNTIME_BYTES(runtime.bucket_count) ||
        (uint64_t)runtime_va + runtime.bytes > UINT32_MAX) return FALSE;
    if (r->profile_arrays) {
        if (p.bucket_count != r->profile.bucket_count) return FALSE;
        stored = (kntwr_profile_runtime_header *)((uint8_t *)r->profile_arrays + image_bytes);
        if (stored->bytes != runtime.bytes) return FALSE;
    } else {
        r->profile_arrays = (uint32_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, image_bytes + runtime.bytes);
        if (!r->profile_arrays) return FALSE;
        r->profile = p;
        stored = (kntwr_profile_runtime_header *)((uint8_t *)r->profile_arrays + image_bytes);
        *stored = runtime;
    }
    r->have_profile = FALSE;
    if (!remote_read(r->proc, p.hist_va, r->profile_arrays, bytes) ||
        !remote_read(r->proc, p.tick_hist_va, r->profile_arrays + p.bucket_count, bytes) ||
        !remote_read(r->proc, p.frames_hist_va, r->profile_arrays + p.bucket_count * 2, bytes))
        return FALSE;
    for (phase = 0; phase < KNTWR_PROFILE_MAIN_PHASES; ++phase)
        if (!remote_read(r->proc, KNTWR_PROFILE_PHASE_FIELD(&p, phase, hist_va),
                         r->profile_arrays + p.bucket_count * (3 + phase), bytes)) return FALSE;
    stored = (kntwr_profile_runtime_header *)((uint8_t *)r->profile_arrays + image_bytes);
    if (!remote_read(r->proc, runtime_va, stored, runtime.bytes)) return FALSE;
    /* Metadata is immutable while sampling; never trust a changed layout. */
    if (stored->magic != runtime.magic || stored->version != runtime.version || stored->bytes != runtime.bytes ||
        stored->runtime_base != runtime.runtime_base || stored->runtime_size != runtime.runtime_size ||
        stored->bucket_bytes != runtime.bucket_bytes || stored->bucket_count != runtime.bucket_count ||
        stored->histogram_count != runtime.histogram_count || stored->pair_capacity != runtime.pair_capacity ||
        stored->wait_capacity != runtime.wait_capacity) return FALSE;
    stored->selected_site = r->opt.profile_site;
    r->profile = p;
    r->have_profile = TRUE;
    return TRUE;
}

static void print_profile_threads(const kntwr_profile_status *p)
{
    uint32_t order[KNTWR_PROFILE_THREADS], count = 0, i, rank;
    for (i = 0; i < KNTWR_PROFILE_THREADS; ++i) {
        if (!p->thread_id[i]) continue;
        for (rank = count; rank && p->in_image[i] > p->in_image[order[rank - 1]]; --rank)
            order[rank] = order[rank - 1];
        order[rank] = i;
        ++count;
    }
    say(L"  Process threads during simulation ticks (sorted by image samples; EIP occupancy, not CPU accounting):\n");
    say(L"      thread id    samples     image%%     wait%%      tbb%%\n");
    for (rank = 0; rank < count; ++rank) {
        double scale;
        i = order[rank];
        scale = p->thread_samples[i] ? 100.0 / p->thread_samples[i] : 0.0;
        say(L"    %11lu %10lu %9.2f%% %8.2f%% %8.2f%%%ls\n",
            (unsigned long)p->thread_id[i], (unsigned long)p->thread_samples[i],
            scale * p->in_image[i], scale * p->in_wait[i], scale * p->in_tbb[i],
            p->thread_id[i] == p->tick_thread_id ? L"  tick" : L"");
    }
    /* Render-load tag: the busiest non-tick thread is the renderer; its image share during ticks is the only
       camera-dependent quantity in a run. Compare it across runs before trusting sub-2 ms tick deltas. */
    for (rank = 0; rank < count; ++rank) {
        i = order[rank];
        if (p->thread_id[i] == p->tick_thread_id || !p->thread_samples[i]) continue;
        say(L"  render-load tag: busiest non-tick thread %lu at %.2f%% image occupancy during ticks (camera/render pressure indicator)\n",
            (unsigned long)p->thread_id[i], 100.0 * p->in_image[i] / p->thread_samples[i]);
        break;
    }
}

static void print_profile_waits(const kntwr_profile_status *p)
{
    uint32_t order[KNTWR_PROFILE_WAIT_HANDLES], count = 0, i, rank;
    for (i = 0; i < KNTWR_PROFILE_WAIT_HANDLES; ++i) {
        if (!p->wait_count[i]) continue;
        for (rank = count; rank && p->wait_count[i] > p->wait_count[order[rank - 1]]; --rank)
            order[rank] = order[rank - 1];
        order[rank] = i;
        ++count;
    }
    say(L"  Tick thread %lu: top 8 NtWaitForSingleObject HANDLE values ([ESP+4], exact tracked counts):\n",
        (unsigned long)p->tick_thread_id);
    for (rank = 0; rank < count; ++rank) {
        i = order[rank];
        say(L"    0x%08lX %10lu\n", (unsigned long)p->wait_handle[i], (unsigned long)p->wait_count[i]);
    }
    say(L"    unsafe reads=%lu; untracked observations after 4096 distinct handles=%lu\n",
        (unsigned long)p->wait_read_failed, (unsigned long)p->wait_overflow);
    say(L"  Tick-executing thread wait stubs: single=%lu multiple=%lu delay=%lu alert=%lu keyed_release=%lu keyed_wait=%lu (of %lu tick samples)\n",
        (unsigned long)p->tick_wait_kind[0], (unsigned long)p->tick_wait_kind[1], (unsigned long)p->tick_wait_kind[2],
        (unsigned long)p->tick_wait_kind[3], (unsigned long)p->tick_wait_kind[4], (unsigned long)p->tick_wait_kind[5],
        (unsigned long)p->tick_samples);
}

static void print_profile_top(const wchar_t *name, const uint32_t *counts, const kntwr_profile_status *p,
                              uint32_t samples, uint32_t limit)
{
    struct { uint32_t bucket, count; } top[30] = {{0, 0}};
    uint32_t i, rank;
    for (i = 0; i < p->bucket_count; ++i) {
        uint32_t count = counts[i];
        if (!count || count <= top[limit - 1].count) continue;
        for (rank = limit - 1; rank && count > top[rank - 1].count; --rank)
            top[rank] = top[rank - 1];
        top[rank].bucket = i;
        top[rank].count = count;
    }
    if (limit == 30)
        say(L"Profile: top 30 frames (main-image 64-byte buckets; preferred-base addresses; %% of %lu gated samples)\n",
            (unsigned long)samples);
    else
        say(L"Profile %ls: top 20 main-image 64-byte buckets (preferred-base addresses; %% of %lu observations)\n",
            name, (unsigned long)samples);
    for (rank = 0; rank < limit && top[rank].count; ++rank)
        say(L"  0x%08lX  %10lu  %7.3f%%\n",
            (unsigned long)(0x400000u + top[rank].bucket * p->bucket_bytes),
            (unsigned long)top[rank].count,
            samples ? 100.0 * top[rank].count / samples : 0.0);
}

static void print_profile_chains(const wchar_t *name, const uint32_t *counts, const uint32_t *lengths,
                                 const uint32_t chains[][KNTWR_PROFILE_CHAIN_DEPTH],
                                 uint32_t uncaptured, uint32_t samples, uint32_t limit)
{
    struct { uint32_t index, count; } top[12] = {{0, 0}};
    uint32_t i, rank, frame;
    for (i = 0; i < KNTWR_PROFILE_CHAINS; ++i) {
        uint32_t count = counts[i];
        if (!lengths[i] || lengths[i] > KNTWR_PROFILE_CHAIN_DEPTH ||
            !count || count <= top[limit - 1].count) continue;
        for (rank = limit - 1; rank && count > top[rank - 1].count; --rank)
            top[rank] = top[rank - 1];
        top[rank].index = i;
        top[rank].count = count;
    }
    say(L"Profile %ls: top %lu retained ordered chains (first 64 distinct; preferred-base VAs; %% of %lu samples)\n",
        name, (unsigned long)limit, (unsigned long)samples);
    say(L"  Stack scan from ESP upward, not an unwind; repeated frames preserved; uncaptured=%lu.\n",
        (unsigned long)uncaptured);
    for (rank = 0; rank < limit && top[rank].count; ++rank) {
        i = top[rank].index;
        say(L"  %10lu  %7.3f%%  ", (unsigned long)top[rank].count,
            samples ? 100.0 * top[rank].count / samples : 0.0);
        for (frame = 0; frame < lengths[i]; ++frame)
            say(L"%ls0x%08lX", frame ? L" <- " : L"", (unsigned long)chains[i][frame]);
        say(L"\n");
    }
}

static void print_profile_main(const kntwr_profile_status *p, const uint32_t *arrays)
{
    static const wchar_t *const names[KNTWR_PROFILE_MAIN_PHASES] = {
        L"main A1 (tick start)", L"main B (post-tick)", L"main C (otherwise)", L"main A2 (remaining tick)"
    };
    static const wchar_t *const kinds[6] = { L"single", L"multiple-set", L"delay",
        L"alert", L"keyed_release", L"keyed_wait" };
    uint32_t phase, index, i, rank;
    say(L"Main-thread phase profile: thread=%lu; A1=first %lu ms of active tick, A2=remaining active tick,\n"
        L"  B=within %lu ms after exit, C=otherwise. A1/A2 take precedence over B.\n",
        (unsigned long)p->main_thread_id, (unsigned long)p->main_start_tick_ms, (unsigned long)p->main_post_tick_ms);
    say(L"  Shares use ALL successful main-thread samples in each phase (including waits/non-image EIPs).\n");
    say(L"  Module refresh failures=%lu, capacity omissions=%lu; ranges refresh about every 2 s.\n",
        (unsigned long)p->module_refresh_failed, (unsigned long)p->module_omitted);
    say(L"  kntwr includes clones; driver=nv*/atiu*/ig*, msvcr=msvcr*; unlisted modules (including KernelBase) count as other.\n");
    for (index = 0; index < KNTWR_PROFILE_MAIN_PHASES; ++index) {
        uint32_t order[KNTWR_PROFILE_WAIT_HANDLES], count = 0, samples, waits;
        const uint32_t *counts, *handles, *handle_kinds, *wait_kinds, *modules;
        phase = k_profile_phase_order[index];
        samples = KNTWR_PROFILE_PHASE_FIELD(p, phase, samples);
        waits = KNTWR_PROFILE_PHASE_FIELD(p, phase, wait);
        counts = KNTWR_PROFILE_PHASE_FIELD(p, phase, wait_count);
        handles = KNTWR_PROFILE_PHASE_FIELD(p, phase, wait_handle);
        handle_kinds = KNTWR_PROFILE_PHASE_FIELD(p, phase, wait_handle_kind);
        wait_kinds = KNTWR_PROFILE_PHASE_FIELD(p, phase, wait_kind);
        modules = KNTWR_PROFILE_PHASE_FIELD(p, phase, modules);
        say(L"  %ls: samples=%lu waits=%lu wait=%.3f%%\n", names[phase],
            (unsigned long)samples, (unsigned long)waits, samples ? 100.0 * waits / samples : 0.0);
        say(L"    Module EIP occupancy (%% of phase samples):\n");
        for (i = 0; i < KNTWR_PROFILE_MODULE_COUNT; ++i)
            say(L"      %-12hs %10lu %8.3f%%\n", k_profile_modules[i], (unsigned long)modules[i],
                samples ? 100.0 * modules[i] / samples : 0.0);
        say(L"    Wait-stub occupancy:");
        for (i = 0; i < 6; ++i) say(L" %ls=%lu", kinds[i], (unsigned long)wait_kinds[i]);
        say(L"\n    Top handles by exact (stub, HANDLE) counts:\n");
        for (i = 0; i < KNTWR_PROFILE_WAIT_HANDLES; ++i) {
            if (!counts[i]) continue;
            for (rank = count; rank && counts[i] > counts[order[rank - 1]]; --rank)
                order[rank] = order[rank - 1];
            order[rank] = i;
            ++count;
        }
        for (rank = 0; rank < count; ++rank) {
            uint32_t kind;
            i = order[rank];
            kind = handle_kinds[i];
            say(L"      %-14ls 0x%08lX %10lu\n", kind < 6 ? kinds[kind] : L"unknown",
                (unsigned long)handles[i], (unsigned long)counts[i]);
        }
        say(L"    unsafe reads=%lu; untracked observations after 4096 (stub, HANDLE) keys=%lu\n",
            (unsigned long)KNTWR_PROFILE_PHASE_FIELD(p, phase, wait_read_failed),
            (unsigned long)KNTWR_PROFILE_PHASE_FIELD(p, phase, wait_overflow));
        print_profile_top(names[phase], arrays + p->bucket_count * phase, p, samples, 20);
    }
    say(L"  Wait EIPs are occupancy, not proof of blocking. Multiple-set rows count each distinct set member;\n");
    say(L"  delay/alert have no HANDLE; keyed-event HANDLE may be NULL and does not identify the key.\n");
    print_profile_chains(L"main A1", p->main_start_chain_count, p->main_start_chain_len,
                         p->main_start_chains, p->main_start_chain_uncaptured, p->main_samples[KNTWR_PROFILE_PHASE_A1], 10);
    print_profile_chains(L"main B", p->main_post_chain_count, p->main_post_chain_len,
                         p->main_post_chains, p->main_post_chain_uncaptured, p->main_samples[KNTWR_PROFILE_PHASE_B], 10);
}

static void print_profile_main_diff(const kntwr_profile_status *p, const uint32_t *arrays,
                                    uint32_t first, uint32_t second)
{
    struct { uint32_t bucket; double first, second, delta; } top[20] = {{0, 0, 0, 0}};
    uint32_t i, rank, count = 0;
    const uint32_t *a = arrays + p->bucket_count * first, *b = arrays + p->bucket_count * second;
    const uint32_t samples_a = KNTWR_PROFILE_PHASE_FIELD(p, first, samples);
    const uint32_t samples_b = KNTWR_PROFILE_PHASE_FIELD(p, second, samples);
    say(L"Profile main %hs vs %hs: top 20 bucket share differences, descending (percentage points; per-tick work candidates)\n",
        k_profile_phases[first], k_profile_phases[second]);
    if (!samples_a || !samples_b) {
        say(L"  Unavailable: both phases need samples (%hs=%lu %hs=%lu).\n",
            k_profile_phases[first], (unsigned long)samples_a, k_profile_phases[second], (unsigned long)samples_b);
        return;
    }
    for (i = 0; i < p->bucket_count; ++i) {
        double share_a, share_b, delta;
        if (!a[i] && !b[i]) continue;
        share_a = 100.0 * a[i] / samples_a;
        share_b = 100.0 * b[i] / samples_b;
        delta = share_a - share_b;
        if (count == 20 && delta <= top[19].delta) continue;
        if (count < 20) ++count;
        for (rank = count - 1; rank && delta > top[rank - 1].delta; --rank)
            top[rank] = top[rank - 1];
        top[rank].bucket = i;
        top[rank].first = share_a;
        top[rank].second = share_b;
        top[rank].delta = delta;
    }
    say(L"    preferred VA  first samples second samples first share second share first-second pp\n");
    for (rank = 0; rank < count; ++rank) {
        i = top[rank].bucket;
        say(L"    0x%08lX %10lu %10lu %8.3f%% %8.3f%% %+10.3f\n",
            (unsigned long)(0x400000u + i * p->bucket_bytes), (unsigned long)a[i], (unsigned long)b[i],
            top[rank].first, top[rank].second, top[rank].delta);
    }
}

static void print_profile_runtime(const kntwr_profile_runtime_header *header)
{
    static const wchar_t *const names[KNTWR_PROFILE_RUNTIME_HISTOGRAMS] = {
        L"all observed threads", L"actual tick owner", L"workers (heuristic)", L"selected-gate tick owner"
    };
    const uint32_t *histograms = KNTWR_PROFILE_RUNTIME_HIST(header);
    const kntwr_profile_runtime_pair *pairs = KNTWR_PROFILE_RUNTIME_PAIR_TABLE(header);
    const kntwr_profile_runtime_wait *waits = KNTWR_PROFILE_RUNTIME_WAIT_TABLE(header);
    uint32_t table, i, rank;
    struct { uint32_t rva, key, count; } top[20];
    say(L"Profile runtime: module base=0x%08lX size=0x%08lX; selected site=%ld (-1=whole tick).\n",
        (unsigned long)header->runtime_base, (unsigned long)header->runtime_size,
        header->selected_site ? (long)header->selected_site - 1 : -1L);
    say(L"  Workers exclude actual tick owner and published AI thread; not exact pool membership.\n");
    say(L"  All-thread runtime samples cover actual ticks plus main-thread observations outside ticks.\n");
    for (table = 0; table < KNTWR_PROFILE_RUNTIME_HISTOGRAMS + 2; ++table) {
        uint32_t size = table < KNTWR_PROFILE_RUNTIME_HISTOGRAMS ? header->bucket_count :
            table == KNTWR_PROFILE_RUNTIME_HISTOGRAMS ? header->pair_capacity : header->wait_capacity;
        ZeroMemory(top, sizeof top);
        for (i = 0; i < size; ++i) {
            uint32_t count, rva, key = 0;
            if (table < KNTWR_PROFILE_RUNTIME_HISTOGRAMS) {
                count = histograms[table * header->bucket_count + i]; rva = i * header->bucket_bytes;
            } else if (table == KNTWR_PROFILE_RUNTIME_HISTOGRAMS) {
                count = pairs[i].count; rva = pairs[i].rva; key = pairs[i].frame_rva;
            } else {
                count = waits[i].count; rva = waits[i].rva; key = waits[i].kind;
            }
            if (!count || count <= top[19].count) continue;
            for (rank = 19; rank && count > top[rank - 1].count; --rank) top[rank] = top[rank - 1];
            top[rank].rva = rva; top[rank].key = key; top[rank].count = count;
        }
        say(L"  Top 20 runtime %ls:\n", table < KNTWR_PROFILE_RUNTIME_HISTOGRAMS ? names[table] :
            table == KNTWR_PROFILE_RUNTIME_HISTOGRAMS ? L"tick owner / main-image frame pairs" : L"tick wait-stub callers (exact RVAs)");
        for (rank = 0; rank < 20 && top[rank].count; ++rank) {
            say(L"    RVA 0x%08lX  %10lu", (unsigned long)top[rank].rva, (unsigned long)top[rank].count);
            if (table == KNTWR_PROFILE_RUNTIME_HISTOGRAMS)
                say(L"  frame RVA=0x%08lX preferred VA=0x%08lX", (unsigned long)top[rank].key,
                    (unsigned long)(0x400000u + top[rank].key));
            else if (table == KNTWR_PROFILE_RUNTIME_HISTOGRAMS + 1)
                say(L"  wait kind=%lu", (unsigned long)top[rank].key);
            say(L"\n");
        }
    }
    say(L"  Frame pairs=%lu dropped=%lu (stack-scan hints, not proof of active site; do not sum gates).\n",
        (unsigned long)header->pair_count, (unsigned long)header->pair_overflow);
    say(L"  Wait callers=%lu dropped=%lu; samples=%lu unresolved=%lu direct=%lu scanned=%lu (scans may be stale).\n",
        (unsigned long)header->wait_count, (unsigned long)header->wait_overflow,
        (unsigned long)header->wait_samples, (unsigned long)header->wait_unresolved,
        (unsigned long)header->wait_direct, (unsigned long)header->wait_scanned);
}

static BOOL write_profile(Run *r)
{
    kntwr_profile_status p;
    const kntwr_profile_runtime_header *runtime;
    wchar_t path[MAXP + 16], tmp[MAXP + 20];
    HANDLE file;
    DWORD wrote, bytes, error = 0;
    if (!(r->opt.mask & KNTWR_PROFILE)) return TRUE;
    if (!r->have_profile) {
        errsay(L"no complete profiling snapshot is available (sampling may not have started).\n");
        return FALSE;
    }
    p = r->profile;
    runtime = (const kntwr_profile_runtime_header *)(r->profile_arrays + p.bucket_count * (3 + KNTWR_PROFILE_MAIN_PHASES));
    say(L"Profile: %lu samples, %lu failed, %lu rounds; runtime=%lu clones=%lu tbb=%lu wait=%lu other=%lu outside-tick=%lu.\n",
        (unsigned long)p.samples, (unsigned long)p.failed, (unsigned long)p.rounds,
        (unsigned long)p.overflow[0], (unsigned long)p.overflow[1], (unsigned long)p.overflow[2],
        (unsigned long)p.overflow[3], (unsigned long)p.overflow[4], (unsigned long)p.overflow[5]);
    say(L"  Enumeration failures=%lu, capacity omissions=%lu, reused thread rows=%lu; tick samples=%lu.\n",
        (unsigned long)p.enumeration_failed, (unsigned long)p.thread_limit,
        (unsigned long)p.thread_replaced, (unsigned long)p.tick_samples);
    print_profile_threads(&p);
    print_profile_waits(&p);
    print_profile_top(L"all-thread EIP (critical-path candidates)", r->profile_arrays, &p, p.samples, 20);
    print_profile_top(L"tick-thread EIP", r->profile_arrays + p.bucket_count, &p, p.tick_samples, 20);
    print_profile_top(L"frames", r->profile_arrays + p.bucket_count * 2, &p, p.tick_samples, 30);
    print_profile_chains(L"tick", p.chain_count, p.chain_len, p.chains, p.chain_uncaptured, p.tick_samples, 12);
    print_profile_main(&p, r->profile_arrays + p.bucket_count * 3);
    print_profile_main_diff(&p, r->profile_arrays + p.bucket_count * 3, KNTWR_PROFILE_PHASE_A1, KNTWR_PROFILE_PHASE_C);
    print_profile_main_diff(&p, r->profile_arrays + p.bucket_count * 3, KNTWR_PROFILE_PHASE_A1, KNTWR_PROFILE_PHASE_A2);
    print_profile_main_diff(&p, r->profile_arrays + p.bucket_count * 3, KNTWR_PROFILE_PHASE_B, KNTWR_PROFILE_PHASE_C);
    print_profile_runtime(runtime);
    if (!r->opt.receipt[0]) {
        say(L"No --receipt path: profile printed only; no binary written.\n");
        return TRUE;
    }
    _snwprintf_s(path, MAXP + 16, _TRUNCATE, L"%ls.profile.bin", r->opt.receipt);
    _snwprintf_s(tmp, MAXP + 20, _TRUNCATE, L"%ls.tmp", path);
    file = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        win_fail(L"creating the profile temp file", GetLastError());
        return FALSE;
    }
    p.hist_va = p.tick_hist_va = p.frames_hist_va = 0;
    ZeroMemory(p.main_hist_va, sizeof p.main_hist_va);
    p.main_rest.hist_va = 0;
    bytes = p.bucket_count * sizeof(uint32_t) * (3 + KNTWR_PROFILE_MAIN_PHASES);
    if (!WriteFile(file, &p, sizeof p, &wrote, NULL) || wrote != sizeof p ||
        !WriteFile(file, r->profile_arrays, bytes, &wrote, NULL) || wrote != bytes ||
        !WriteFile(file, p.chain_count, sizeof p.chain_count, &wrote, NULL) || wrote != sizeof p.chain_count ||
        !WriteFile(file, p.chain_len, sizeof p.chain_len, &wrote, NULL) || wrote != sizeof p.chain_len ||
        !WriteFile(file, p.chains, sizeof p.chains, &wrote, NULL) || wrote != sizeof p.chains ||
        !WriteFile(file, &p.chain_uncaptured, sizeof p.chain_uncaptured, &wrote, NULL) || wrote != sizeof p.chain_uncaptured ||
        !WriteFile(file, runtime, runtime->bytes, &wrote, NULL) || wrote != runtime->bytes ||
        !FlushFileBuffers(file))
        error = GetLastError() ? GetLastError() : ERROR_WRITE_FAULT;
    CloseHandle(file);
    if (!error && !MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        error = GetLastError();
    if (error) {
        DeleteFileW(tmp);
        win_fail(L"writing the profile", error);
        return FALSE;
    }
    say(L"Profile written: %ls (%lu-byte LE ABI %lu header; all/tick/frames/main A1/B/C/A2 arrays; tick chain trailer; NTR8 runtime tables).\n",
        path, (unsigned long)p.size, (unsigned long)p.abi);
    return TRUE;
}

/* A launch that failed after CreateProcessW: nothing of the suspended process may survive. */
static void launch_abort(PROCESS_INFORMATION *pi)
{
    TerminateProcess(pi->hProcess, 1);
    WaitForSingleObject(pi->hProcess, 2000);
    CloseHandle(pi->hThread);
    CloseHandle(pi->hProcess);
}

/* Releases launcher resources; game shutdown, when requested, happens before this. */
static int finish(Run *r, int code, const wchar_t *outcome)
{
    r->outcome = outcome;
    finalize_trace(r);
    if (r->trace && !write_trace(r) && (code == EXIT_OK || code == EXIT_INTERRUPTED)) code = EXIT_RECEIPT;
    if (!write_tick_log(r) && (code == EXIT_OK || code == EXIT_INTERRUPTED)) code = EXIT_RECEIPT;
    if (r->orders.stream && (!order_drain(&r->orders) || r->orders.stream->dropped || r->orders.stream->faults)
        && (code == EXIT_OK || code == EXIT_INTERRUPTED)) code = EXIT_RECEIPT;
    if (r->timer_stream.requested) {
        BOOL timer_ok = kntwr_timer_collector_finish(&r->timer_stream, r->stop_confirmed);
        if (!timer_ok || !r->timer_stream.available || !r->timer_stream.saw_status)
            if (code == EXIT_OK || code == EXIT_INTERRUPTED) code = EXIT_RECEIPT;
    }
    if (r->sample_stream.requested) {
        if (!r->sample_stream.bound && r->timer_stream.saw_status)
            kntwr_sample_collector_bind(&r->sample_stream, r->timer_stream.session_id, r->timer_stream.qpc_frequency);
        if (!kntwr_sample_collector_finish(&r->sample_stream, r->stop_confirmed))
            if (code == EXIT_OK || code == EXIT_INTERRUPTED) code = EXIT_RECEIPT;
    }
    print_capacity(r);
    print_collide(r);
    print_loco(r);
    print_memory(r);
    if (r->opt.receipt[0]) {
        if (!write_receipt(r, code)) {
            if (code == EXIT_OK) code = EXIT_RECEIPT;
        } else {
            say(L"Receipt written: %ls\n", r->opt.receipt);
        }
    }
    if (r->profile_arrays) { HeapFree(GetProcessHeap(), 0, r->profile_arrays); r->profile_arrays = NULL; }
    if (r->trace) { HeapFree(GetProcessHeap(), 0, r->trace); r->trace = NULL; }
    if (r->tick_log.entries) { HeapFree(GetProcessHeap(), 0, r->tick_log.entries); r->tick_log.entries = NULL; }
    if (r->tick_log.clocks) { HeapFree(GetProcessHeap(), 0, r->tick_log.clocks); r->tick_log.clocks = NULL; }
    if (r->tick_log.receipt_storage) { HeapFree(GetProcessHeap(), 0, r->tick_log.receipt_storage); r->tick_log.receipt_storage = NULL; }
    kntwr_timer_collector_close(&r->timer_stream);
    kntwr_sample_collector_close(&r->sample_stream);
    order_close(&r->orders);
    if (r->proc) { CloseHandle(r->proc); r->proc = NULL; }
    if (r->exe_file) { CloseHandle(r->exe_file); r->exe_file = NULL; }
    if (r->dll_file) { CloseHandle(r->dll_file); r->dll_file = NULL; }
    return code;
}

/* ------------------------------------------------------------------------------------------------ install & monitor */
/* Freeze EVERY thread of pid so a non-atomic write into an already-loaded DLL (mss32.dll's rel32 at RVA 0x314EF straddles a dword
   boundary) cannot tear on another thread (e.g. the Miles mixer).  Threads can be created while enumerating, so snapshots repeat
   until a whole pass finds no thread that is not already frozen and had no failure.  Any unrecoverable failure unwinds every
   suspension taken so far and returns FALSE: the caller must then not write. */
typedef struct ThreadFreeze {
    HANDLE *h;
    DWORD *tid;
    unsigned n, cap;
} ThreadFreeze;

static BOOL freeze_has(const ThreadFreeze *f, DWORD tid)
{
    unsigned i;
    for (i = 0; i < f->n; ++i) if (f->tid[i] == tid) return TRUE;
    return FALSE;
}

static void thaw_threads(ThreadFreeze *f)
{
    unsigned i;
    for (i = 0; i < f->n; ++i) { ResumeThread(f->h[i]); CloseHandle(f->h[i]); }
    if (f->h) HeapFree(GetProcessHeap(), 0, f->h);
    if (f->tid) HeapFree(GetProcessHeap(), 0, f->tid);
    memset(f, 0, sizeof *f);
}

static BOOL freeze_threads(DWORD pid, ThreadFreeze *f, wchar_t *why, size_t why_cap)
{
    enum { kMaxPasses = 64 };
    int pass;
    memset(f, 0, sizeof *f);
    why[0] = 0;
    for (pass = 0; pass < kMaxPasses; ++pass) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        THREADENTRY32 te;
        BOOL progress = FALSE, failed = FALSE;
        DWORD last_err = 0;
        if (snap == INVALID_HANDLE_VALUE) {
            _snwprintf_s(why, why_cap, _TRUNCATE, L"thread snapshot failed (Win32 %lu)", (unsigned long)GetLastError());
            thaw_threads(f);
            return FALSE;
        }
        te.dwSize = sizeof te;
        if (Thread32First(snap, &te)) {
            do {
                HANDLE th;
                if (te.th32OwnerProcessID != pid || freeze_has(f, te.th32ThreadID)) continue;
                th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (!th) { failed = TRUE; last_err = GetLastError(); continue; }   /* may have exited since the snapshot: next pass decides */
                if (SuspendThread(th) == (DWORD)-1) { failed = TRUE; last_err = GetLastError(); CloseHandle(th); continue; }
                if (f->n == f->cap) {
                    unsigned cap = f->cap ? f->cap * 2u : 64u;
                    HANDLE *nh = f->h ? (HANDLE *)HeapReAlloc(GetProcessHeap(), 0, f->h, cap * sizeof *nh) : (HANDLE *)HeapAlloc(GetProcessHeap(), 0, cap * sizeof *nh);
                    DWORD *nt;
                    if (nh) f->h = nh;
                    nt = nh ? (f->tid ? (DWORD *)HeapReAlloc(GetProcessHeap(), 0, f->tid, cap * sizeof *nt) : (DWORD *)HeapAlloc(GetProcessHeap(), 0, cap * sizeof *nt)) : NULL;
                    if (nt) f->tid = nt;
                    if (!nh || !nt) {
                        ResumeThread(th); CloseHandle(th); CloseHandle(snap);
                        _snwprintf_s(why, why_cap, _TRUNCATE, L"out of memory while tracking suspended threads");
                        thaw_threads(f);
                        return FALSE;
                    }
                    f->cap = cap;
                }
                f->h[f->n] = th;
                f->tid[f->n] = te.th32ThreadID;
                f->n++;
                progress = TRUE;
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
        if (!progress && !failed) return TRUE;     /* a clean pass found nothing new: every thread is stopped */
        if (failed && !progress) {
            _snwprintf_s(why, why_cap, _TRUNCATE, L"a thread could not be opened/suspended (Win32 %lu)", (unsigned long)last_err);
            if (pass >= 8) { thaw_threads(f); return FALSE; }   /* transient (thread exiting) vs persistent */
        }
        Sleep(1);
    }
    _snwprintf_s(why, why_cap, _TRUNCATE, L"the process kept creating threads (%d passes)", (int)kMaxPasses);
    thaw_threads(f);
    return FALSE;
}

static const wchar_t *rc_text(int rc)
{
    return rc == RC_TIMEOUT ? L"timed out (the remote thread may still be running; its memory was not freed)"
           : rc == RC_DIED ? L"the game process exited"
                           : L"CreateRemoteThread failed";
}

/* The initial thread has not run, so kernel32 and its LoadLibraryW cannot be assumed to exist.  Match the remote
   ntdll image to this x86 launcher's system ntdll before transferring the local LdrLoadDll export offset. */
static BOOL resolve_remote_ldrloaddll(Run *r, uint32_t *addr)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    FARPROC p = ntdll ? GetProcAddress(ntdll, "LdrLoadDll") : NULL;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS32 *nt;
    uint64_t cursor = 0;
    uint32_t off;

    if (!p) { win_fail(L"early ntdll resolution: resolving local LdrLoadDll", GetLastError()); return FALSE; }
    dos = (const IMAGE_DOS_HEADER *)ntdll;
    nt = (const IMAGE_NT_HEADERS32 *)((const uint8_t *)ntdll + dos->e_lfanew);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386 || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        errsay(L"early ntdll resolution: the local system ntdll is not a valid x86 PE32 image.\n");
        return FALSE;
    }
    off = (uint32_t)((uintptr_t)p - (uintptr_t)ntdll);
    if (off >= nt->OptionalHeader.SizeOfImage) {
        errsay(L"early ntdll resolution: local LdrLoadDll is outside the verified system image.\n");
        return FALSE;
    }

    /* The loader list is unavailable before initial-thread startup. The kernel
       image mappings already exist; inspect each allocation's header once. */
    while (cursor <= UINT32_MAX) {
        MEMORY_BASIC_INFORMATION region;
        uint64_t next;
        if (VirtualQueryEx(r->proc, (LPCVOID)(uintptr_t)cursor, &region, sizeof region) != sizeof region) {
            DWORD error = GetLastError();
            if (error == ERROR_INVALID_PARAMETER) break;
            win_fail(L"early ntdll resolution: querying mapped images", error);
            return FALSE;
        }
        next = (uint64_t)(uintptr_t)region.BaseAddress + region.RegionSize;
        if (next <= cursor) {
            errsay(L"early ntdll resolution: invalid mapped-region extent.\n");
            return FALSE;
        }
        if (region.State == MEM_COMMIT && region.Type == MEM_IMAGE &&
            region.BaseAddress == region.AllocationBase) {
            const uint32_t base = (uint32_t)(uintptr_t)region.AllocationBase;
            RemoteIdent id;
            IMAGE_EXPORT_DIRECTORY exports;
            char name[sizeof("ntdll.dll")];
            if (!read_remote_ident(r->proc, base, TRUE, &id) &&
                id.ts == nt->FileHeader.TimeDateStamp &&
                id.size_of_image == nt->OptionalHeader.SizeOfImage &&
                id.checksum == nt->OptionalHeader.CheckSum &&
                (uint64_t)base + id.size_of_image <= UINT64_C(0x100000000) &&
                id.dir_rva && id.dir_size >= sizeof exports &&
                (uint64_t)id.dir_rva + sizeof exports <= id.size_of_image &&
                remote_read(r->proc, base + id.dir_rva, &exports, sizeof exports) &&
                (uint64_t)exports.Name + sizeof name <= id.size_of_image &&
                remote_read(r->proc, base + exports.Name, name, sizeof name) &&
                name[sizeof name - 1] == '\0' && _stricmp(name, "ntdll.dll") == 0) {
                MEMORY_BASIC_INFORMATION code;
                DWORD access;
                const uint32_t target = base + off;
                if (VirtualQueryEx(r->proc, (LPCVOID)(uintptr_t)target, &code, sizeof code) != sizeof code)
                    return FALSE;
                access = code.Protect & 0xffu;
                if (code.State != MEM_COMMIT || code.AllocationBase != region.AllocationBase ||
                    (code.Protect & PAGE_GUARD) ||
                    (access != PAGE_EXECUTE && access != PAGE_EXECUTE_READ &&
                     access != PAGE_EXECUTE_READWRITE && access != PAGE_EXECUTE_WRITECOPY)) {
                    errsay(L"early ntdll resolution: verified LdrLoadDll target is not executable.\n");
                    return FALSE;
                }
                *addr = target;
                say(L"Verified pre-loader ntdll image at 0x%08lX; LdrLoadDll at 0x%08lX.\n",
                    (unsigned long)base, (unsigned long)target);
                return TRUE;
            }
        }
        cursor = next;
    }
    errsay(L"early ntdll resolution: no mapped x86 ntdll matches the local system image identity.\n");
    return FALSE;
}

typedef struct EarlyLoadBlock {
    uint32_t ldr_load_dll;
    uint16_t length, maximum_length;
    uint32_t buffer;
    uint32_t status;
    uint32_t module;
    wchar_t path[1];
} EarlyLoadBlock;

/* Load and verify the runtime, then install the immutable large-mode schema while the game's initial thread is suspended. */
static BOOL early_variant_bootstrap(Run *r)
{
    /* x86 thread proc: preserve LdrLoadDll(NULL, NULL, &unicode_at_4, &module_at_16)'s NTSTATUS at offset 12,
       then return the HMODULE or 0. */
    static const uint8_t stub[] = {
        0x55, 0x8B, 0xEC, 0x53, 0x8B, 0x5D, 0x08,       /* push ebp; mov ebp,esp; push ebx; mov ebx,[ebp+8] */
        0x8D, 0x43, 0x10, 0x50, 0x8D, 0x43, 0x04, 0x50, /* push &module; push &unicode */
        0x6A, 0x00, 0x6A, 0x00, 0xFF, 0x13,             /* push 0; push 0; call [ebx] */
        0x89, 0x43, 0x0C,                               /* mov [ebx+12],eax (actual NTSTATUS) */
        0x85, 0xC0, 0x78, 0x05, 0x8B, 0x43, 0x10,       /* test eax,eax; js fail; mov eax,[ebx+16] (NT_SUCCESS) */
        0xEB, 0x02, 0x31, 0xC0,                         /* jmp done; fail: xor eax,eax */
        0x5B, 0xC9, 0xC2, 0x04, 0x00                    /* done: pop ebx; leave; ret 4 */
    };
    uint32_t ldr = 0, mem = 0, ldr_status = 0, loaded = 0;
    SIZE_T path_bytes, data_bytes, total, wrote = 0;
    uint8_t *local;
    EarlyLoadBlock *block;
    DWORD code = 0, err = 0;
    int rc;

    if (!resolve_remote_ldrloaddll(r, &ldr)) return FALSE;
    path_bytes = (wcslen(r->dll_path) + 1) * sizeof(wchar_t);
    if (path_bytes > 65535u) { errsay(L"early remote stub: runtime DLL path is too long for UNICODE_STRING.\n"); return FALSE; }
    data_bytes = offsetof(EarlyLoadBlock, path) + path_bytes;
    total = data_bytes + sizeof stub;
    mem = (uint32_t)(uintptr_t)VirtualAllocEx(r->proc, NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) { win_fail(L"early remote stub: VirtualAllocEx", GetLastError()); return FALSE; }
    local = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
    if (!local) {
        errsay(L"early remote stub: out of memory.\n");
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    block = (EarlyLoadBlock *)local;
    block->ldr_load_dll = ldr;
    block->length = (uint16_t)(path_bytes - sizeof(wchar_t));
    block->maximum_length = (uint16_t)path_bytes;
    block->buffer = mem + (uint32_t)offsetof(EarlyLoadBlock, path);
    memcpy(block->path, r->dll_path, path_bytes);
    memcpy(local + data_bytes, stub, sizeof stub);
    if (!WriteProcessMemory(r->proc, (LPVOID)(uintptr_t)mem, local, total, &wrote) || wrote != total ||
        !FlushInstructionCache(r->proc, (LPCVOID)(uintptr_t)(mem + data_bytes), sizeof stub)) {
        win_fail(L"early remote stub: writing the LdrLoadDll call block", GetLastError());
        HeapFree(GetProcessHeap(), 0, local);
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    HeapFree(GetProcessHeap(), 0, local);

    say(L"Loading the runtime before the first game instruction through remote ntdll!LdrLoadDll ...\n");
    rc = remote_call(r, mem + (uint32_t)data_bytes, mem, 60000, 0xFFFFu, &code, &err);
    if (rc != RC_OK) {
        if (rc == RC_CREATE) win_fail(L"CreateRemoteThread(early LdrLoadDll stub)", err);
        else if (rc == RC_DIED) report_remote_death(r, L"early LdrLoadDll stub");
        else errsay(L"early LdrLoadDll stub %ls.\n", rc_text(rc));
        if (rc == RC_TIMEOUT) r->remote_leaked = TRUE;
        else if (rc != RC_DIED) VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    if (!remote_read(r->proc, mem + (uint32_t)offsetof(EarlyLoadBlock, status), &ldr_status, sizeof ldr_status) ||
        !remote_read(r->proc, mem + (uint32_t)offsetof(EarlyLoadBlock, module), &loaded, sizeof loaded)) {
        errsay(L"early LdrLoadDll completed, but its NTSTATUS/HMODULE result block could not be read; the initial thread was not resumed.\n");
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    if ((LONG)ldr_status < 0 || loaded == 0) {
        errsay(L"early LdrLoadDll failed for \"%ls\" (NTSTATUS 0x%08lX, HMODULE 0x%08lX); the initial thread was not resumed.\n",
               r->dll_path, (unsigned long)ldr_status, (unsigned long)loaded);
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    if (code != loaded) {
        errsay(L"early LdrLoadDll result mismatch (NTSTATUS 0x%08lX, HMODULE 0x%08lX, thread return 0x%08lX); the initial thread was not resumed.\n",
               (unsigned long)ldr_status, (unsigned long)loaded, (unsigned long)code);
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    if (!accept_loaded_runtime(r, loaded, L"early LdrLoadDll")) {
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }

    say(L"Installing the large-battle visual-variant schema before the initial thread resumes ...\n");
    rc = remote_call(r, r->dll_base + r->dll.variant_bootstrap_rva, r->exe_base, 60000, 0xFFFF0000u, &code, &err);
    if (rc != RC_OK) {
        if (rc == RC_CREATE) win_fail(L"CreateRemoteThread(kntwr_variant_bootstrap)", err);
        else if (rc == RC_DIED) report_remote_death(r, L"kntwr_variant_bootstrap");
        else errsay(L"kntwr_variant_bootstrap %ls.\n", rc_text(rc));
        if (rc == RC_TIMEOUT) r->remote_leaked = TRUE;
        else if (rc != RC_DIED) VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    if (code != 0) {
        errsay(L"kntwr_variant_bootstrap failed before the first game instruction (returned 0x%08lX).\n", (unsigned long)code);
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return FALSE;
    }
    VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
    say(L"Large-battle visual-variant schema installed before the first game instruction.\n");
    return TRUE;
}

static int install_runtime(Run *r)
{
    ReadyScan scan, last;
    uint64_t t0 = now_ms(), stable = 0;
    DWORD err = 0, code = 0;
    int rc;
    FileId pid_id;
    wchar_t proc_path[MAXP];
    DWORD plen = MAXP;
    uint32_t ll_addr = 0, mem = 0;
    SIZE_T plen_bytes, total;
    uint8_t *local = NULL;
    const wchar_t *why;
    RemoteIdent id;
    FileId mod_id;

    if (r->opt.unit_order_trace && !order_open(&r->orders,r->pid,r->opt.receipt)) {
        errsay(L"Could not create the unit order stream or its .unit-orders.csv sidecar.\n");
        return EXIT_RECEIPT;
    }
    memset(&last, 0, sizeof last);
    say(L"Waiting for the game's loader to settle (up to %lu s) ...\n", (unsigned long)r->opt.inject_timeout_s);
    for (;;) {
        DWORD w;
        if (g_stop) { errsay(L"interrupted before the runtime was installed; the game was left running unmodified.\n"); return EXIT_INTERRUPTED; }
        if (!process_alive(r->proc)) {
            GetExitCodeProcess(r->proc, &code);
            r->game_exited = TRUE;
            r->game_exit = code;
            errsay(L"the game exited (code 0x%08lX) before the runtime could be installed. If Steam relaunched the game "
                   L"in a different process, start Steam first and retry.\n", (unsigned long)code);
            return EXIT_LAUNCH;
        }
        if (now_ms() - t0 > (uint64_t)r->opt.inject_timeout_s * 1000u) {
            errsay(L"the game process did not finish loading within %lu s; runtime not installed.\n", (unsigned long)r->opt.inject_timeout_s);
            return EXIT_INSTALL;
        }
        memset(&scan, 0, sizeof scan);
        rc = module_walk(r->pid, ready_cb, &scan, &err);
        if (rc == 0 && scan.has_kernel32 && scan.has_user32) {
            if (scan.count != last.count) { last.count = scan.count; stable = now_ms(); }
            else if (now_ms() - stable >= 500) break;
        } else {
            last.count = 0;
        }
        w = WaitForSingleObject(r->proc, 100);
        (void)w;
    }

    /* Lifetime verification: the process image is the validated file, and the first module is that image. */
    if (!QueryFullProcessImageNameW(r->proc, 0, proc_path, &plen)) { win_fail(L"querying the game's image path", GetLastError()); return EXIT_INSTALL; }
    if (!file_id_path(proc_path, &pid_id) || !same_id(&pid_id, &r->exe_id)) {
        errsay(L"the running process image \"%ls\" is not the validated Napoleon.exe \"%ls\"; runtime not installed.\n", proc_path, r->exe_path);
        return EXIT_INSTALL;
    }
    if (!file_id_path(scan.main_path, &mod_id) || !same_id(&mod_id, &r->exe_id)) {
        errsay(L"the game's main module \"%ls\" is not the validated Napoleon.exe \"%ls\"; runtime not installed.\n", scan.main_path, r->exe_path);
        return EXIT_INSTALL;
    }
    why = read_remote_ident(r->proc, scan.main_base, FALSE, &id);
    if (why) { errsay(L"the game's main module at 0x%08lX is not a valid x86 image: %ls.\n", (unsigned long)scan.main_base, why); return EXIT_INSTALL; }
    r->exe_base = scan.main_base;
    say(L"Game pid %lu, main image base 0x%08lX%ls.\n", (unsigned long)r->pid, (unsigned long)r->exe_base,
        r->exe_base == 0x400000u ? L"" : L" (relocated)");
    if (r->gp_applied && r->gp_rep.proof_site_va && r->gp_rep.proof_section_va) {
        uint8_t sb[5], cb[8];
        SIZE_T n1 = 0, n2 = 0;
        if (ReadProcessMemory(r->proc, (LPCVOID)(uintptr_t)r->gp_rep.proof_site_va, sb, 5, &n1) && n1 == 5 &&
            ReadProcessMemory(r->proc, (LPCVOID)(uintptr_t)r->gp_rep.proof_section_va, cb, 8, &n2) && n2 == 8 &&
            memcmp(sb, r->gp_rep.proof_site_bytes, 5) == 0 && memcmp(cb, r->gp_rep.proof_section_bytes, 8) == 0) {
            r->gp_live_verified = TRUE;
            say(L"  gameplay patch live: trampoline 0x%08lX -> 0x%08lX (%02X %02X %02X %02X %02X), .sq4 @ 0x%08lX (%02X %02X %02X %02X %02X %02X %02X %02X).\n",
                (unsigned long)r->gp_rep.proof_site_va, (unsigned long)r->gp_rep.proof_target_va,
                sb[0], sb[1], sb[2], sb[3], sb[4], (unsigned long)r->gp_rep.proof_section_va,
                cb[0], cb[1], cb[2], cb[3], cb[4], cb[5], cb[6], cb[7]);
        } else {
            errsay(L"live read-back of the in-memory gameplay patch failed; runtime not installed.\n");
            return EXIT_INSTALL;
        }
    }
    if (r->mss32_state == MSS_STOCK) {
        NameFind mf;
        uint32_t msz = 0, tries;
        const uint8_t *mb = kntwr_gp_mss32_blob(&msz);
        kntwr_gp_pm mm_ctx;
        kntwr_gp_memory mm;
        ThreadFreeze fz;
        wchar_t why_freeze[256];
        unsigned fz_count;
        int mrc;
        mf.name = L"mss32.dll";
        mf.base = mf.size = 0;
        /* mss32.dll is a static import, mapped before the entry point; the loader has settled, so a bounded retry covers a
           transient enumeration failure.  Never a silent skip. */
        for (tries = 0; tries < 50 && !mf.base; ++tries) {
            if (tries) Sleep(100);
            mf.base = mf.size = 0;
            if (module_walk(r->pid, name_cb, &mf, &err) <= 0) mf.base = 0;
        }
        if (!mf.base) {
            errsay(L"mss32.dll is stock on disk but was not found among the game's modules after %u tries (Win32 %lu); the in-memory audio patch "
                   L"cannot be applied, so the runtime was NOT installed.\n", tries, (unsigned long)err);
            return EXIT_INSTALL;
        }
        r->mss32_base = mf.base;
        if (!freeze_threads(r->pid, &fz, why_freeze, 256)) {
            errsay(L"cannot freeze every game thread (%ls); refusing the mss32.dll write, the runtime was NOT installed.\n", why_freeze);
            return EXIT_INSTALL;
        }
        fz_count = fz.n;
        kntwr_gp_pm_init(&mm_ctx, r->proc);
        mm = kntwr_gp_pm_memory(&mm_ctx);
        mrc = kntwr_gp_apply(&mm, mf.base, 0x21100000u, mb, msz, &r->mss32_rep);
        if (mrc != 0 && r->mss32_rep.rollback == KNTWR_GP_ROLLBACK_FAILED) {
            /* The patch is partly written and could not be undone: the launcher-owned game must not run. */
            errsay(L"applying the in-memory mss32.dll patch failed and could not be rolled back: %hs. Terminating the launched game (pid %lu).\n",
                   r->mss32_rep.error, (unsigned long)r->pid);
            TerminateProcess(r->proc, 1);
            WaitForSingleObject(r->proc, 5000);
            r->game_exited = TRUE;
            r->game_exit = 1;
            thaw_threads(&fz);
            return EXIT_INSTALL;
        }
        thaw_threads(&fz);   /* only after success, nothing-written, or a verified rollback */
        if (mrc != 0) {
            errsay(L"applying the in-memory mss32.dll patch failed (%ls): %hs.\n",
                   r->mss32_rep.rollback == KNTWR_GP_ROLLBACK_RESTORED ? L"original bytes restored and verified" : L"nothing was written", r->mss32_rep.error);
            return EXIT_INSTALL;
        }
        r->mss32_applied = TRUE;
        say(L"  mss32.dll patch applied in memory at 0x%08lX (%lu runs, %lu bytes, %u threads frozen).\n",
            (unsigned long)mf.base, (unsigned long)r->mss32_rep.runs_applied, (unsigned long)r->mss32_rep.bytes_applied, fz_count);
    }

    if (!r->dll_base && !resolve_remote_loadlibrary(r, &ll_addr)) return EXIT_INSTALL;

    /* One remote page-granular block: [0,sizeof kntwr_config) kntwr_config, [sizeof kntwr_config,...) runtime DLL path. */
    plen_bytes = (wcslen(r->dll_path) + 1) * sizeof(wchar_t);
    total = sizeof r->cfg + plen_bytes;
    mem = (uint32_t)(uintptr_t)VirtualAllocEx(r->proc, NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) { win_fail(L"VirtualAllocEx in the game", GetLastError()); return EXIT_INSTALL; }
    local = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
    if (!local) { errsay(L"out of memory.\n"); VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE); return EXIT_INSTALL; }

    r->cfg.image_base = r->exe_base;
    memcpy(local, &r->cfg, sizeof r->cfg);
    memcpy(local + sizeof r->cfg, r->dll_path, plen_bytes);
    {
        SIZE_T wrote = 0;
        if (!WriteProcessMemory(r->proc, (LPVOID)(uintptr_t)mem, local, total, &wrote) || wrote != total) {
            win_fail(L"WriteProcessMemory in the game", GetLastError());
            HeapFree(GetProcessHeap(), 0, local);
            VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
            return EXIT_INSTALL;
        }
    }
    HeapFree(GetProcessHeap(), 0, local);

    if (!r->dll_base) {
        say(L"Loading %ls into the game ...\n", r->dll_path);
        rc = remote_call(r, ll_addr, mem + sizeof r->cfg, 60000, 0xFFFFu, &code, &err);
        if (rc != RC_OK) {
            if (rc == RC_CREATE) win_fail(L"CreateRemoteThread(LoadLibraryW)", err);
            else if (rc == RC_DIED) report_remote_death(r, L"remote LoadLibraryW");
            else errsay(L"remote LoadLibraryW %ls.\n", rc_text(rc));
            if (rc == RC_TIMEOUT) r->remote_leaked = TRUE;
            else if (rc != RC_DIED) VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
            return EXIT_INSTALL;
        }
        if (code == 0) {
            note_game_exit(r);
            errsay(L"LoadLibraryW returned NULL inside the game for \"%ls\" (missing dependency, wrong architecture or blocked "
                   L"load). %ls\n", r->dll_path,
                   r->game_exited ? L"The game process has since exited." : L"The game keeps running unmodified.");
            VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
            return EXIT_INSTALL;
        }
        if (!accept_loaded_runtime(r, code, L"LoadLibraryW")) {
            VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
            return EXIT_INSTALL;
        }
    } else {
        say(L"Reusing the runtime loaded and verified before the first game instruction at 0x%08lX.\n", (unsigned long)r->dll_base);
    }

    rc = remote_call(r, r->dll_base + r->dll.start_rva, mem, 30000, 0xFFFF0000u, &code, &err);
    if (rc != RC_OK) {
        if (rc == RC_CREATE) win_fail(L"CreateRemoteThread(kntwr_start)", err);
        else if (rc == RC_DIED) report_remote_death(r, L"kntwr_start");
        else errsay(L"kntwr_start %ls.\n", rc_text(rc));
        if (rc == RC_TIMEOUT) r->remote_leaked = TRUE;
        else if (rc != RC_DIED) VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return EXIT_INSTALL;
    }
    if (code != 0) {
        errsay(L"kntwr_start rejected the configuration or failed (returned 0x%08lX).\n", (unsigned long)code);
        {
            kntwr_status s;
            const wchar_t *sw;
            if (read_status(r, &s, &sw)) { r->last = s; r->have_status = TRUE; print_status(&s, r->opt.mask); }
        }
        VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);
        return EXIT_INSTALL;
    }
    VirtualFreeEx(r->proc, (LPVOID)(uintptr_t)mem, 0, MEM_RELEASE);   /* kntwr_start copied the config; thread has returned */
    return EXIT_OK;
}

/* Stop wait policy. A runtime tick can run for tens of seconds, and kntwr_stop only confirms
   KNTWR_STOPPED after the tick owner drains, slots are restored, and modules are stopped. The launcher therefore
   waits at least kStopTimeoutMs and keeps waiting up to kStopProgressCapMs while the status still changes.
   A successful large-battle Stop deliberately leaves the visual-variant representation installed until game
   process exit; stop_confirmed covers the drained runtime, not restoration of that process-lifetime schema. */
enum { kStopTimeoutMs = 15000, kStopProgressCapMs = 60000 };

static BOOL request_stop(Run *r)
{
    DWORD code = 0, err = 0;
    int rc;
    kntwr_status s;
    const wchar_t *why;
    uint64_t t0, last_change;
    BOOL have_prev = FALSE;
    kntwr_status prev;
    say(L"Stopping the runtime (restoring hooks); the game keeps running ...\n");
    rc = remote_call(r, r->dll_base + r->dll.stop_rva, 0, kStopProgressCapMs, 0xFFFF0000u, &code, &err);
    if (rc != RC_OK) {
        if (rc == RC_CREATE) win_fail(L"CreateRemoteThread(kntwr_stop)", err);
        else if (rc == RC_DIED) report_remote_death(r, L"kntwr_stop");
        else errsay(L"kntwr_stop %ls.\n", rc_text(rc));
        if (rc == RC_TIMEOUT) r->remote_leaked = TRUE;
        return FALSE;
    }
    if (code != 0) { errsay(L"kntwr_stop returned 0x%08lX.\n", (unsigned long)code); }
    t0 = last_change = now_ms();
    memset(&prev, 0, sizeof prev);
    for (;;) {
        uint64_t t;
        if (read_status(r, &s, &why)) {
            r->last = s;
            if (r->have_overlay) memcpy(r->last.overlay_words, r->overlay_words, sizeof r->overlay_words);
            r->have_status = TRUE;
            if (s.phase == KNTWR_STOPPED) break;
            if (s.phase == KNTWR_FAILED) break;
            if (!have_prev || memcmp(&prev, &s, sizeof s)) { prev = s; have_prev = TRUE; last_change = now_ms(); }
        }
        if (!process_alive(r->proc)) break;
        t = now_ms();
        /* Give up after kStopTimeoutMs without progress, or at the hard cap regardless. */
        if (t - t0 > kStopProgressCapMs || (t - t0 > kStopTimeoutMs && t - last_change > kStopTimeoutMs)) break;
        Sleep(50);
    }
    if (r->have_status) print_status(&r->last, r->opt.mask);
    r->stop_confirmed = code == 0 && r->have_status && r->last.phase == KNTWR_STOPPED;
    return r->stop_confirmed;
}

static void observe_status(Run *r, const kntwr_status *s)
{
    if (s->phase == KNTWR_ACTIVE) {
        if (!r->active_generations || r->last_active_generation != s->generation) {
            ++r->active_generations;
            r->last_active_generation = s->generation;
        }
        if (r->waiting_after_active) {
            ++r->battle_reactivations;
            r->waiting_after_active = FALSE;
        }
        r->battle_active = TRUE;
        if (r->have_status && r->last.phase == KNTWR_ACTIVE &&
            r->last.generation == s->generation && r->last.model == s->model &&
            r->last.root == s->root && s->tick >= r->last.tick)
            r->battle_tick_advance += s->tick - r->last.tick;
    } else if (s->phase == KNTWR_WAITING_BATTLE && r->battle_active) {
        ++r->battle_returns;
        r->battle_active = FALSE;
        r->waiting_after_active = TRUE;
    }
    if (s->workers > r->peak_workers) r->peak_workers = s->workers;
    if (s->storage_bytes > r->peak_storage_bytes) r->peak_storage_bytes = s->storage_bytes;
    if (s->retained_bytes > r->peak_retained_bytes) r->peak_retained_bytes = s->retained_bytes;
    ++r->status_samples;
    observe_crash(r, s);
    r->last = *s;
    if (r->have_overlay) memcpy(r->last.overlay_words, r->overlay_words, sizeof r->overlay_words);
    r->have_status = TRUE;
}

static BOOL CALLBACK close_game_window(HWND window, LPARAM param)
{
    Run *r = (Run *)param;
    DWORD pid = 0;
    /* A signaled retained handle also prevents targeting a recycled process ID. */
    if (WaitForSingleObject(r->proc, 0) != WAIT_TIMEOUT) return FALSE;
    GetWindowThreadProcessId(window, &pid);
    if (pid == r->pid && PostMessageW(window, WM_CLOSE, 0, 0))
        ++r->game_close_windows;
    return TRUE;
}

static BOOL close_observed_game(Run *r)
{
    DWORD wait;
    r->game_close_requested = TRUE;
    if (!r->proc || !r->pid) {
        r->game_stop_error = ERROR_INVALID_HANDLE;
        return FALSE;
    }
    wait = WaitForSingleObject(r->proc, 0);
    if (wait == WAIT_TIMEOUT) {
        say(L"Closing only the launched game (pid %lu); allowing 10 s for WM_CLOSE.\n", (unsigned long)r->pid);
        EnumWindows(close_game_window, (LPARAM)r);
        wait = WaitForSingleObject(r->proc, 10000);
        if (wait == WAIT_TIMEOUT) {
            if (!TerminateProcess(r->proc, ERROR_TIMEOUT)) {
                DWORD error = GetLastError();
                if (WaitForSingleObject(r->proc, 0) != WAIT_OBJECT_0) {
                    r->game_stop_error = error;
                    win_fail(L"terminating the launched game", error);
                    return FALSE;
                }
            } else {
                r->game_terminated = TRUE;
            }
            wait = WaitForSingleObject(r->proc, 5000);
        }
    }
    if (wait != WAIT_OBJECT_0) {
        r->game_stop_error = wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
        win_fail(L"waiting for the launched game to exit", r->game_stop_error);
        return FALSE;
    }
    r->game_exited = TRUE;
    if (!GetExitCodeProcess(r->proc, &r->game_exit)) {
        r->game_stop_error = GetLastError();
        return FALSE;
    }
    return TRUE;
}

/* A requested exit owns this launched process, not an arbitrary attached game.
   Keep capacity/query/bitmap hooks and native TBB lifetime protection resident
   while WM_CLOSE destroys the battle. Stopping first can restore unsafe native
   routes in a still-live high-serial world. The process join below is the final
   lifetime barrier; no remote stop/free is legal after the process has exited. */
static BOOL close_guarded_game(Run *r)
{
    return close_observed_game(r);
}

static int monitor(Run *r)
{
    uint64_t t0 = now_ms(), last_stats = t0, last_receipt = 0, last_profile = 0, first_ok_deadline = t0 + 15000;
    uint64_t last_trace = 0, last_timer = 0, last_va = 0;
    BOOL have_prev = FALSE;
    uint32_t prev_phase = 0, prev_active = 0, prev_gen = 0, prev_err = 0;
    unsigned bad = 0;
    const wchar_t *why = L"";
    wchar_t rq[192];

    if (attribution_enabled(r)) {
        r->trace = (TickTrace *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *r->trace);
        if (!r->trace) {
            errsay(L"unable to allocate the tick trace capture buffers.\n");
            return EXIT_RECEIPT;
        }
    }
    r->outcome = L"observing";
    mask_str(r->opt.mask, rq, 192);
    say(L"Runtime started (workers=%lu, requested=[%ls]). Monitoring until the game exits%ls.\n", (unsigned long)r->opt.workers, rq,
        r->opt.observe_s ? L" or the observation bound elapses" : L" (Ctrl+C stops the runtime, not the game)");
    capture_overlay_report(r, TRUE);
    for (;;) {
        kntwr_status s;
        DWORD w;
        if (r->orders.stream && !order_drain(&r->orders)) return EXIT_RECEIPT;
        r->observed_ms = now_ms() - t0;
        if ((r->opt.mask & KNTWR_PROFILE) && (!last_profile || now_ms() - last_profile >= 1000)) {
            read_profile(r);
            last_profile = now_ms();
        }
        if (r->trace && r->active_generations && (r->opt.tick_log[0] || !last_trace || now_ms() - last_trace >= 1000)) {
            read_trace(r);
            last_trace = now_ms();
        }
        if ((r->opt.timer_stream[0] || r->opt.sample_stream[0]) && (!last_timer || now_ms() - last_timer >= 50)) {
            if (!kntwr_timer_collector_poll(&r->timer_stream)) return EXIT_RECEIPT;
            if (r->sample_stream.requested && !r->sample_stream.bound && r->timer_stream.saw_status)
                if (!kntwr_sample_collector_bind(&r->sample_stream, r->timer_stream.session_id, r->timer_stream.qpc_frequency))
                    return EXIT_RECEIPT;
            if (!kntwr_sample_collector_poll(&r->sample_stream)) return EXIT_RECEIPT;
            last_timer = now_ms();
        }
        if (r->tick_log.failed) return EXIT_RECEIPT;
        if (r->opt.receipt[0] && (!last_receipt || now_ms() - last_receipt >= 1000)) {
            if (!write_receipt(r, -1)) return EXIT_RECEIPT;
            last_receipt = now_ms();
        }
        if (g_stop) {
            BOOL profile_ok, ok;
            finalize_trace(r);
            if (!read_profile(r)) say(L"Final profile read unavailable; using the last complete periodic copy if retained.\n");
            profile_ok = write_profile(r);
            ok = request_stop(r);
            r->stop_requested = TRUE;
            note_game_exit(r);
            if (r->game_exited)
                say(ok ? L"Runtime stopped cleanly. The game has exited (exit status 0x%08lX%ls).\n"
                       : L"Runtime stop did not complete cleanly. The game has exited (exit status 0x%08lX%ls).\n",
                    (unsigned long)r->game_exit, exit_status_name(r->game_exit));
            else
                say(ok ? L"Runtime stopped cleanly. Game left running (pid %lu).\n" : L"Runtime stop did not complete cleanly. Game left running (pid %lu).\n", (unsigned long)r->pid);
            return !ok ? EXIT_STOP_FAILED : (!profile_ok ? EXIT_RECEIPT : EXIT_INTERRUPTED);
        }
        if (r->opt.observe_s && now_ms() - t0 >= (uint64_t)r->opt.observe_s * 1000u) {
            BOOL profile_ok;
            finalize_trace(r);
            r->observation_complete = TRUE;
            say(L"Observation bound (%lu s) reached (game pid %lu).\n",
                (unsigned long)r->opt.observe_s, (unsigned long)r->pid);
            if (r->have_status) { print_status(&r->last, r->opt.mask); print_counters(&r->last); print_module_words(r); }
            if (!read_profile(r)) say(L"Final profile read unavailable; using the last complete periodic copy if retained.\n");
            profile_ok = write_profile(r);
            if (r->opt.exit_game_after_observe) {
                if (!close_guarded_game(r)) return EXIT_GAME_STOP_FAILED;
            } else {
                note_game_exit(r);
                if (r->game_exited)
                    say(L"The game has exited (exit status 0x%08lX%ls); the runtime was left unchanged.\n",
                        (unsigned long)r->game_exit, exit_status_name(r->game_exit));
                else
                    say(L"Game and runtime are left running, unchanged.\n");
            }
            return !profile_ok ? EXIT_RECEIPT : (r->ever_full ? EXIT_OK : EXIT_NOT_ACTIVE);
        }
        w = WaitForSingleObject(r->proc, r->opt.tick_log[0] ? 10 : ((r->opt.timer_stream[0] || r->opt.sample_stream[0]) ? 50 : 200));
        if (w == WAIT_OBJECT_0) {
            GetExitCodeProcess(r->proc, &r->game_exit);
            r->game_exited = TRUE;
            say(L"Game exited with code 0x%08lX.\n", (unsigned long)r->game_exit);
            if (r->have_status) { print_status(&r->last, r->opt.mask); print_crash(&r->last); if (r->opt.va_watch) print_va_watch(&r->last, TRUE); }
            if (r->game_exit == KNTWR_CAPACITY_FATAL_EXCEPTION) {
                errsay(L"Large-battle capacity guard refused an unsupported or unrecoverable state before unsafe native writes; inspect the last capacity counters and error detail. No stock fallback was attempted.\n");
                if (r->have_status) print_capacity(r);
            }
            if (r->game_exit != 0) say(L"  (non-zero exit: the runtime state above is the last snapshot taken before exit)\n");
            if (r->opt.mask & KNTWR_PROFILE)
                say(L"Game exited before final capture; using the last periodic profile snapshot (normally <=1.2 s old).\n");
            if (r->trace && r->active_generations)
                say(L"Game exited before final tick capture; using the last complete periodic tick trace.\n");
            if (!write_profile(r)) return EXIT_RECEIPT;
            if (r->game_exit == KNTWR_CAPACITY_FATAL_EXCEPTION) return EXIT_RUNTIME_FAILED;
            return r->ever_full ? EXIT_OK : EXIT_NOT_ACTIVE;
        }
        if (!read_status(r, &s, &why)) {
            ++bad;
            if (!r->have_status && now_ms() > first_ok_deadline) {
                errsay(L"no valid runtime status within 15 s of kntwr_start: %ls.\n", why);
                return EXIT_INSTALL;
            }
            if (r->have_status && bad >= 50) {
                errsay(L"runtime status unreadable for %u consecutive polls: %ls.\n", bad, why);
                return EXIT_RUNTIME_FAILED;
            }
            continue;
        }
        bad = 0;
        observe_status(r, &s);
        if (s.phase == KNTWR_WAITING_BATTLE || s.phase == KNTWR_ACTIVATING || s.phase == KNTWR_ACTIVE) r->ever_armed = TRUE;
        if (!have_prev || s.phase != prev_phase || s.active_mask != prev_active || s.generation != prev_gen || s.error != prev_err) {
            have_prev = TRUE;
            prev_phase = s.phase;
            prev_active = s.active_mask;
            prev_gen = s.generation;
            prev_err = s.error;
            switch (s.phase) {
            case KNTWR_VERIFYING: say(L"Runtime verifying the live image ...\n"); break;
            case KNTWR_WAITING_BATTLE: say(L"Runtime ARMED: waiting for a battle. NOT active yet.\n"); break;
            case KNTWR_ACTIVATING: say(L"Runtime activating ...\n"); break;
            case KNTWR_ACTIVE:
                if ((s.active_mask & r->opt.mask) == r->opt.mask) {
                    r->ever_full = TRUE;
                    say(L"Runtime ACTIVE: every requested feature is active.\n");
                } else {
                    if(s.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK])
                        say(L"Runtime ACTIVE with VA-budget fallback: LOCO uses originals; collision retains guarded native audit; budget_refusals=%lu; other features continue.\n",
                            (unsigned long)s.memory_words[KNTWR_MEM_BUDGET_REFUSALS]);
                    else say(L"Runtime ACTIVE but PARTIAL: not every requested feature is active.\n");
                }
                capture_overlay_report(r, TRUE);
                break;
            case KNTWR_RESTORING: say(L"Runtime restoring original code ...\n"); break;
            case KNTWR_FAILED: errsay(L"runtime reported FAILED.\n"); break;
            case KNTWR_STOPPED: say(L"Runtime STOPPED.\n"); break;
            default: break;
            }
            print_status(&s, r->opt.mask);
            last_stats = now_ms();
        } else if (s.phase == KNTWR_ACTIVE && now_ms() - last_stats >= 15000) {
            print_counters(&s);
            last_stats = now_ms();
        }
        if (r->opt.va_watch && now_ms() - last_va >= 10000) { print_va_watch(&s, FALSE); last_va = now_ms(); }
        if (s.phase == KNTWR_FAILED) {
            errsay(L"runtime failure: error=0x%08lX detail=0x%08lX. Requesting safe stop; live large-battle guards cannot be detached.\n",
                   (unsigned long)s.error, (unsigned long)s.error_detail);
            write_profile(r);
            request_stop(r);
            r->stop_requested = TRUE;
            return EXIT_RUNTIME_FAILED;
        }
        if (s.phase == KNTWR_STOPPED) {
            errsay(L"runtime stopped without a launcher request.\n");
            write_profile(r);
            return EXIT_RUNTIME_FAILED;
        }
    }
}

/* ------------------------------------------------------------------------------------------------ launch */
static BOOL napoleon_running(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    BOOL any = FALSE;
    if (snap == INVALID_HANDLE_VALUE) {
        win_fail(L"enumerating processes", GetLastError());
        return TRUE;   /* cannot prove there is no conflicting instance */
    }
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, GAME_EXE_NAME) == 0) {
                wchar_t path[MAXP];
                DWORD n = MAXP;
                HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                path[0] = 0;
                if (p) {
                    if (!QueryFullProcessImageNameW(p, 0, path, &n)) path[0] = 0;
                    CloseHandle(p);
                }
                errsay(L"Napoleon.exe is already running (pid %lu, %ls). Close it first; this launcher never terminates processes it did not start.\n",
                       (unsigned long)pe.th32ProcessID, path[0] ? path : L"image path not accessible");
                any = TRUE;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return any;
}

typedef LONG(NTAPI *nt_query_proc_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static BOOL query_peb32_image_base(HANDLE proc, uint32_t *out)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    nt_query_proc_fn nq = ntdll ? (nt_query_proc_fn)GetProcAddress(ntdll, "NtQueryInformationProcess") : NULL;
    ULONG_PTR peb = 0;
    ULONG got = 0;
    SIZE_T rd = 0;
    if (!nq) return FALSE;
    if (nq(proc, 26 /* ProcessWow64Information */, &peb, sizeof peb, &got) != 0 || peb == 0) {
        struct { PVOID a, peb, c, d, e, f; } pbi;
        memset(&pbi, 0, sizeof pbi);
        if (nq(proc, 0 /* ProcessBasicInformation */, &pbi, sizeof pbi, &got) != 0) return FALSE;
        peb = (ULONG_PTR)pbi.peb;
    }
    return ReadProcessMemory(proc, (LPCVOID)(peb + 8), out, 4, &rd) && rd == 4 && *out != 0;
}

static BOOL memory_trace_publish(const wchar_t *path, const char *json, int n)
{
    DWORD wrote;
    HANDLE file;
    BOOL ok;
    if (n <= 0) return FALSE;
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, json, (DWORD)n, &wrote, NULL) && wrote == (DWORD)n && FlushFileBuffers(file);
    return CloseHandle(file) && ok;
}

#define MEMORY_TRACE_PATH_CAP (MAXP + _countof(L".resume.json") - 1)

/* The controller needs a positive PID before even the bootstrap thread can allocate. */
static BOOL memory_trace_gate(const PROCESS_INFORMATION *pi, DWORD timeout_ms, wchar_t *path)
{
    wchar_t name[80];
    const wchar_t *nonce;
    DWORD len, wait;
    HANDLE ready = NULL;
    HANDLE waits[4] = { NULL, NULL, pi->hProcess, NULL };
    FILETIME created, ex, kt, ut, controller, launcher;
    LARGE_INTEGER qpc, freq;
    nt_query_proc_fn query;
    struct { ULONG_PTR reserved[5], parent; } basic;
    char json[384];
    int n;
    BOOL ok = FALSE;

    SetLastError(ERROR_SUCCESS);
    len = GetEnvironmentVariableW(L"KNTWR_MEMORY_TRACE_GATE", path, MAXP);
    if (!len) {
        path[0] = 0;
        return GetLastError() == ERROR_ENVVAR_NOT_FOUND;
    }
    if (len >= MAXP || len < 40 || !((path[0] >= L'A' && path[0] <= L'Z') ||
        (path[0] >= L'a' && path[0] <= L'z')) || path[1] != L':' || path[2] != L'\\') return FALSE;
    nonce = path + len - 37;
    if (nonce[-1] != L'\\' || wcsspn(nonce, L"0123456789abcdefABCDEF") != 32 ||
        wcscmp(nonce + 32, L".json")) return FALSE;

    query = (nt_query_proc_fn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    if (!query || query(GetCurrentProcess(), 0, &basic, sizeof basic, NULL) != 0) return FALSE;
    waits[1] = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)basic.parent);
    /* Reject a recycled controller PID. */
    if (!waits[1] || !GetProcessTimes(waits[1], &controller, &ex, &kt, &ut) ||
        !GetProcessTimes(GetCurrentProcess(), &launcher, &ex, &kt, &ut) ||
        CompareFileTime(&controller, &launcher) > 0) goto done;
    swprintf_s(name, _countof(name), L"Local\\KNTWRMem.%.32ls.ready", nonce);
    ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
    swprintf_s(name, _countof(name), L"Local\\KNTWRMem.%.32ls.abort", nonce);
    waits[0] = OpenEventW(SYNCHRONIZE, FALSE, name);
    swprintf_s(name, _countof(name), L"Local\\KNTWRMem.%.32ls.resume", nonce);
    waits[3] = OpenEventW(SYNCHRONIZE, FALSE, name);
    if (!ready || !waits[0] || !waits[3] || !GetProcessTimes(pi->hProcess, &created, &ex, &kt, &ut) ||
        !QueryPerformanceFrequency(&freq) || !QueryPerformanceCounter(&qpc)) goto done;
    n = sprintf_s(json, sizeof json,
        "{\"version\":1,\"pid\":%lu,\"parent_pid\":%lu,\"controller_pid\":%lu,\"main_thread_id\":%lu,"
        "\"created_filetime\":%llu,\"qpc\":%lld,\"qpc_frequency\":%lld}\n",
        pi->dwProcessId, GetCurrentProcessId(), (DWORD)basic.parent, pi->dwThreadId,
        ((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime, qpc.QuadPart, freq.QuadPart);
    if (!memory_trace_publish(path, json, n) || !SetEvent(ready)) goto done;
    /* Lowest signalled index wins: abort, controller exit, child exit, then release. */
    wait = WaitForMultipleObjects(_countof(waits), waits, FALSE, timeout_ms);
    ok = wait == WAIT_OBJECT_0 + 3;
done:
    if (ready) CloseHandle(ready);
    if (waits[0]) CloseHandle(waits[0]);
    if (waits[1]) CloseHandle(waits[1]);
    if (waits[3]) CloseHandle(waits[3]);
    return ok;
}

static BOOL resume_game_thread(const PROCESS_INFORMATION *pi, wchar_t *trace_path)
{
    const BOOL tracing = *trace_path != 0;
    LARGE_INTEGER before = {0}, after = {0}, freq = {0};
    DWORD previous;
    char json[320];
    int n;
    if (tracing && (!QueryPerformanceFrequency(&freq) || !QueryPerformanceCounter(&before))) {
        errsay(L"Memory trace clock unavailable before primary thread resume.\n");
        return FALSE;
    }
    previous = ResumeThread(pi->hThread);
    if (previous == (DWORD)-1) {
        win_fail(L"ResumeThread(Napoleon.exe)", GetLastError());
        return FALSE;
    }
    if (!tracing) return TRUE;
    if (QueryPerformanceCounter(&after) && !wcscat_s(trace_path, MEMORY_TRACE_PATH_CAP, L".resume.json")) {
        n = sprintf_s(json, sizeof json,
            "{\"version\":1,\"pid\":%lu,\"main_thread_id\":%lu,\"qpc_before\":%lld,\"qpc_after\":%lld,"
            "\"previous_suspend_count\":%lu,\"qpc_frequency\":%lld}\n",
            pi->dwProcessId, pi->dwThreadId, before.QuadPart, after.QuadPart, previous, freq.QuadPart);
        if (memory_trace_publish(trace_path, json, n)) return TRUE;
    }
    errsay(L"Memory trace failed after ResumeThread succeeded; game code may have run. Aborting launch.\n");
    return FALSE;
}

static BOOL launch_game(Run *r)
{
    static wchar_t cmd[32768];
    wchar_t trace_path[MEMORY_TRACE_PATH_CAP];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    FILETIME ex, kt, ut;
    int n;

    if (r->opt.replay[0])
        n = _snwprintf_s(cmd, 32768, _TRUNCATE, L"\"%ls\" game_startup_mode replay \"%ls\"", r->exe_path, r->opt.replay);
    else
        n = _snwprintf_s(cmd, 32768, _TRUNCATE, L"\"%ls\"", r->exe_path);
    if (n < 0) { errsay(L"the game command line is too long.\n"); return FALSE; }
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!r->opt.focus) {
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNOACTIVATE;
    }
    say(L"Launching: %ls\n  working directory: %ls\n", cmd, r->game_dir);
    if (r->opt.tick_digest) {
        wchar_t path[MAXP], sites[16];
        DWORD len = GetFullPathNameW(r->opt.receipt, MAXP, path, NULL);
        swprintf_s(sites, _countof(sites), L"%u", r->opt.digest_sites);
        if (!len || len + 16 >= MAXP || wcscat_s(path, MAXP, L".tick-digest.csv") ||
            !SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_CSV", path) ||
            !SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_SITES", sites) ||
            !SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_END", r->opt.tick_digest_end ? L"1" : L"0")) {
            errsay(L"Cannot set the tick digest sidecar path.\n");
            return FALSE;
        }
    } else SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_CSV", NULL);
    /* Steam integration: a game created outside Steam has no app id, so SteamAPI_Init cannot attach (no steam_appid.txt, no
       RestartAppIfNecessary) and multiplayer, lobbies and the overlay are unavailable. Give the child what a Steam launch gives
       it; values already present (KNTWR started by Steam or by the user) are kept. --no-steam opts out of Steam integration. */
    if (r->opt.steam) {
        static const wchar_t *const steam_vars[2] = { L"SteamAppId", L"SteamGameId" };
        wchar_t val[64];
        int v;
        for (v = 0; v < 2; ++v) {
            const DWORD got = GetEnvironmentVariableW(steam_vars[v], val, 64);
            const BOOL keep = got > 0 && got < 64;
            if (!keep) SetEnvironmentVariableW(steam_vars[v], KNTWR_STEAM_APP_ID);
            say(L"  steam: %ls=%ls (%ls)\n", steam_vars[v], keep ? val : KNTWR_STEAM_APP_ID, keep ? L"inherited" : L"set by kntwr");
        }
    }
    memset(&pi, 0, sizeof pi);
    {
        /* The stock image ends 0x5000 below a 64 KiB boundary and the patch appends 0xA000 bytes of sections; Windows places
           the PEBs and other allocations in that gap before any game code runs, so a running image cannot reliably be
           extended after creation.  Instead the child is created with one extra input attribute, PS_ATTRIBUTE_MEMORY_RESERVE, reserving exactly
           the computed 64 KiB-aligned tail above the stock image, attached through a scoped wrapper around this process's OWN
           KernelBase import of NtCreateUserProcess.  The installed file, its path, identity, hash and every stock behavior are
           untouched (multiplayer checksums see the stock image); the wrapper wraps only this one creation on this thread and is
           restored immediately afterwards. */
        uint32_t bsz = 0;
        const uint8_t *blob = kntwr_gp_napoleon_blob(&bsz);
        if (kntwr_gp_reserve_plan(r->exe_file, blob, bsz, &r->gp_rsv, &r->gp_rsv_rep) != 0) {
            errsay(L"planning the launch reservation failed at stage %hs (code %lu): %hs. Nothing was started; the installed game was not touched.\n",
                   kntwr_gp_reserve_stage_name(r->gp_rsv_rep.stage), (unsigned long)r->gp_rsv_rep.code, r->gp_rsv_rep.error);
            return FALSE;
        }
        if (kntwr_gp_reserve_hook(&r->gp_rsv, &r->gp_rsv_rep) != 0) {
            errsay(L"installing the launch-reservation wrapper failed at stage %hs (code %lu): %hs. No game was started.\n",
                   kntwr_gp_reserve_stage_name(r->gp_rsv_rep.stage), (unsigned long)r->gp_rsv_rep.code, r->gp_rsv_rep.error);
            kntwr_gp_reserve_dispose(&r->gp_rsv);
            return FALSE;
        }
        say(L"  launch reservation: 0x%lX bytes at 0x%08lX (SizeOfImage 0x%lX -> 0x%lX held at creation via PS_ATTRIBUTE_MEMORY_RESERVE; "
            L"the stock image, its path and its identity are untouched)\n",
            (unsigned long)r->gp_rsv.reserve_size, (unsigned long)r->gp_rsv.reserve_base,
            (unsigned long)r->gp_rsv.stock_soi, (unsigned long)r->gp_rsv.patched_soi);
    }
    {
        const BOOL hooked = r->gp_rsv.hook_installed != 0;
        const BOOL created = CreateProcessW(r->exe_path, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED, NULL, r->game_dir, &si, &pi);
        const DWORD cp_err = created ? 0 : GetLastError();
        if (hooked) {
            /* The import is always restored before anything else looks at the child. */
            kntwr_gp_reserve_report urep;
            if (kntwr_gp_reserve_unhook(&r->gp_rsv, &urep) != 0) {
                r->gp_rsv_rep = urep;
                errsay(L"restoring the import after process creation failed at stage %hs (code %lu): %hs.\n",
                       kntwr_gp_reserve_stage_name(urep.stage), (unsigned long)urep.code, urep.error);
                kntwr_gp_reserve_dispose(&r->gp_rsv);
                if (created) launch_abort(&pi);
                return FALSE;
            }
        }
        kntwr_gp_reserve_dispose(&r->gp_rsv); /* the pin's lifetime is the creation; idempotent on the no-patch path */
        if (!created) {
            if (cp_err == ERROR_ELEVATION_REQUIRED)
                errsay(L"Windows says Napoleon.exe requires elevation. Run KNTWR.exe from an elevated prompt (nothing was started).\n");
            else if (r->gp_rsv.reject)
                errsay(L"the launch-reservation wrapper refused the child creation (reject %lu; %lu call(s) seen, %lu wrapped). Nothing was started.\n",
                       (unsigned long)r->gp_rsv.reject, (unsigned long)r->gp_rsv.calls_seen, (unsigned long)r->gp_rsv.calls_modified);
            else
                win_fail(L"CreateProcessW(Napoleon.exe)", cp_err);
            return FALSE;
        }
    }
    if (!memory_trace_gate(&pi, 60000, trace_path)) {
        errsay(L"Memory trace gate failed, was cancelled or timed out; aborting suspended launch.\n");
        launch_abort(&pi);
        return FALSE;
    }
    {
        uint32_t base = 0;
        if (!query_peb32_image_base(pi.hProcess, &base)) {
            errsay(L"unable to read the suspended game's image base from the PEB.\n");
            launch_abort(&pi);
            return FALSE;
        }
        {
            /* Patch the stock image and correct heap serialization before any game code executes. */
            uint32_t bsz = 0;
            const uint8_t *blob = kntwr_gp_napoleon_blob(&bsz);
            kntwr_gp_pm pm_ctx;
            kntwr_gp_memory pm;
            int grc;
            if (kntwr_gp_reserve_verify(&r->gp_rsv, pi.hProcess, base, &r->gp_rsv_rep) != 0) {
                errsay(L"the launch reservation is not what creation was asked for (stage %hs, code %lu): %hs. The suspended process was terminated, nothing ran.\n",
                       kntwr_gp_reserve_stage_name(r->gp_rsv_rep.stage), (unsigned long)r->gp_rsv_rep.code, r->gp_rsv_rep.error);
                launch_abort(&pi);
                return FALSE;
            }
            kntwr_gp_pm_init(&pm_ctx, pi.hProcess);
            pm_ctx.owned_reserve_base = r->gp_rsv.reserve_base;
            pm_ctx.owned_reserve_size = r->gp_rsv.reserve_size;
            pm = kntwr_gp_pm_memory(&pm_ctx);
            kntwr_gp_filter filter = {0};
            filter.large_battle = TRUE;
            grc = kntwr_gp_apply_filtered(&pm, base, 0x400000u, blob, bsz, &filter, &r->gp_rep);
            if (grc != 0) {
                errsay(L"applying the in-memory gameplay patch failed: %hs (%ls; the suspended process was terminated, nothing ran).\n", r->gp_rep.error,
                       r->gp_rep.phase ? L"the target had already been modified" : L"the target was unchanged");
                launch_abort(&pi);
                return FALSE;
            }
            r->proc = pi.hProcess;
            r->pid = pi.dwProcessId;
            r->exe_base = base;
            r->cfg.main_thread_id = pi.dwThreadId;
            if (!early_variant_bootstrap(r)) {
                launch_abort(&pi);
                r->proc = NULL;
                r->pid = 0;
                r->dll_base = r->state_addr = 0;
                return FALSE;
            }
            if (!resume_game_thread(&pi, trace_path)) {
                launch_abort(&pi);
                r->proc = NULL; r->pid = 0; r->dll_base = r->state_addr = 0;
                return FALSE;
            }
            r->gp_applied = TRUE;
            r->exe_base = base;
            say(L"  gameplay patch applied in memory before first instruction: base 0x%08lX (delta %+ld), %lu/%lu runs (%lu B), "
                L"%lu appended sections (0x%lX B at 0x%08lX, %lu relocs).\n",
                (unsigned long)base, (long)(base - 0x400000u), (unsigned long)r->gp_rep.runs_applied, (unsigned long)r->gp_rep.runs_total,
                (unsigned long)r->gp_rep.bytes_applied, (unsigned long)r->gp_rep.sections_mapped, (unsigned long)r->gp_rep.section_bytes,
                (unsigned long)r->gp_rep.section_base_va, (unsigned long)r->gp_rep.section_fixups);
        }
    }
    CloseHandle(pi.hThread);
    r->proc = pi.hProcess;
    r->pid = pi.dwProcessId;
    r->cfg.main_thread_id = pi.dwThreadId;
    GetProcessTimes(r->proc, &r->created, &ex, &kt, &ut);   /* creation time recorded for the receipt */
    say(L"Game started (pid %lu).\n", (unsigned long)r->pid);
    return TRUE;
}

/* KNTWR_VERSION is the quoted CMake project version ("1.0.0").  The two-level widen runs after that macro expands. */
#ifndef KNTWR_VERSION
#error "KNTWR_VERSION must be set from the CMake project version"
#endif
#define KNTWR_WIDE_LIT(s) L##s
#define KNTWR_WIDE(s) KNTWR_WIDE_LIT(s)

/* ------------------------------------------------------------------------------------------------ command line */
static void usage(void)
{
    say(L"KNTWR - Kaung's Napoleon Total War Runtime (native multithreading launcher)\n\n"
        L"usage: KNTWR.exe [--game DIR] [options]\n"
        L"  No options: launch with accepted optimizations, 8 workers, Steam on.\n"
        L"  Mounted officers use infantry spacing; drag ladder, cavalry orbit and large battles\n"
        L"  are on. Wounded animations are off. Multiplayer peers must match build and settings.\n\n"
        L"Launch and setup:\n"
        L"  --game DIR            folder containing Napoleon.exe (default: saved folder, Steam, then picker)\n"
        L"  --setup               pick, validate and save a folder without launching\n"
        L"  --check               validate and print settings without saving, picking or launching\n"
        L"  --no-launch           validate and save the folder without picking or launching\n"
        L"  --replay FILE         open a replay\n"
        L"  --workers N           use 1..16 workers (default 8)\n"
        L"  --no-steam            do not supply Steam app IDs\n"
        L"  --console             attach or open a console (default with no arguments)\n"
        L"  --no-console          skip console attachment\n"
        L"  --focus               allow game-window activation (default: request no activation)\n"
        L"  --allow-concurrent    allow another game instance; timings are not comparable\n"
        L"  --inject-timeout N    installation timeout in seconds, 5..3600 (default 120)\n"
        L"  --version             print the version and exit\n"
        L"  --help                print this help and exit\n\n"
        L"Observation and diagnostics (may affect timings):\n"
        L"  --receipt FILE        write JSON status and outcome; does not enable attribution\n"
        L"  --attribution         collect tick timing and memory attribution (default off)\n"
        L"  --tick-log FILE       enable attribution and drain binary ticks without requiring profiling\n"
        L"  --observe-seconds N   stop monitoring after 1..604800 seconds (0: no limit)\n"
        L"  --exit-game-after-observe  close the launched game at a nonzero observation limit\n"
        L"  --profile             enable attribution and statistical sampling (default off)\n"
        L"  --profile-site N      gate sampling on a timed site (0..%u) instead of the whole tick\n"
        L"  --timer-stream PATH   write timers.ntt9 (requires --profile)\n"
        L"  --sample-ring PATH    write samples.nts1 (requires --profile and --receipt)\n"
        L"  --tick-digest[=end|sites:N]  write a tick digest CSV beside --receipt\n"
        L"  --unit-order-trace    write unit orders to CSV beside --receipt\n"
        L"  --va-watch            sample process address space once per second\n"
        L"  --crash-dumps         write up to two dumps per process on qualifying\n"
        L"                        first-chance exceptions (default OFF; can cause hitches)\n"
        L"  --render-diagnostics  collect renderer counters; disables impostor stream reuse\n"
        L"  Separate opt-ins: KNTWR_MEMORY_TRACE=1 traces memory; add KNTWR_HEAP_CALLERS=1 for heap callers.\n"
        L"  KNTWR_CAPACITY_PROBE=1 enables the capacity probe.\n"
        L"  KNTWR_FRAME_PHASES=1 traces frame phases and disables impostor stream reuse.\n"
        L"  KNTWR_EFFECT_ELIGIBILITY_TRACE=1 disables effect compaction.\n\n"
        L"exit codes: 0 active/ok, 1 usage, 2 unsupported game/runtime, 3 game already running, 4 launch failed,\n"
        L"  5 install failed, 6 runtime failed, 7 armed but never fully active, 8 interrupted (runtime stopped),\n"
        L"  9 runtime stop failed, 10 receipt write failed, 11 launched game shutdown failed\n", KNTWR_PROFILE_SITE_COUNT - 1);
}

static BOOL parse_uint(const wchar_t *s, uint32_t lo, uint32_t hi, uint32_t *out)
{
    uint32_t v = 0;
    if (!*s) return FALSE;
    for (; *s; ++s) {
        uint32_t digit = (uint32_t)(*s - L'0');
        if (digit > 9 || v > (UINT32_MAX - digit) / 10) return FALSE;
        v = v * 10 + digit;
    }
    if (v < lo || v > hi) return FALSE;
    *out = v;
    return TRUE;
}

/* Returns 0 ok, 1 help, 2 version, -1 error.  2 is not a process exit code (process exit 2 is unsupported game). */
static int parse_args(int argc, wchar_t **argv, Options *o)
{
    int i;
    wchar_t env[2];
    memset(o, 0, sizeof *o);
    o->mask = KNTWR_ALL | KNTWR_SOLDIER_TAIL | KNTWR_CAVALRY_ORBIT |
              KNTWR_CLOTH_STREAM_REUSE | KNTWR_EFFECT_ERASE | KNTWR_IMPOSTOR_STREAM_REUSE |
              KNTWR_ACTOR_FRAME | KNTWR_EFFECT_COMPACT | KNTWR_FAR_CULL;
    o->workers = 8;
    o->inject_timeout_s = 120;
    o->steam = TRUE;

    for (i = 1; i < argc; ++i) {
        wchar_t *a = argv[i], *eq = wcschr(a, L'='), *val = NULL;
        wchar_t name[64];
        size_t nl;
        if (wcsncmp(a, L"--", 2) != 0) { errsay(L"unexpected argument \"%ls\".\n", a); return -1; }
        nl = eq ? (size_t)(eq - a) : wcslen(a);
        if (nl >= 64) { errsay(L"unknown option \"%ls\".\n", a); return -1; }
        wmemcpy(name, a, nl);
        name[nl] = 0;
        if (eq) val = eq + 1;
        if (!wcscmp(a, L"--help")) return 1;
        if (!wcscmp(a, L"--version")) return 2;
        if (!wcscmp(a, L"--console") || !wcscmp(a, L"--no-console")) continue; /* handled by wmain */
        if (!wcscmp(a, L"--check")) o->validate_only = TRUE;
        else if (!wcscmp(a, L"--no-launch")) o->no_launch = TRUE;
        else if (!wcscmp(a, L"--setup")) o->setup = TRUE;
        else if (!wcscmp(a, L"--no-steam")) o->steam = FALSE;
        else if (!wcscmp(a, L"--allow-concurrent")) o->allow_concurrent = TRUE;
        else if (!wcscmp(a, L"--focus")) o->focus = TRUE;
        else if (!wcscmp(a, L"--exit-game-after-observe")) o->exit_game_after_observe = TRUE;
        else if (!wcscmp(a, L"--attribution")) o->attribution = TRUE;
        else if (!wcscmp(a, L"--profile")) o->mask |= KNTWR_PROFILE;
        else if (!wcscmp(a, L"--render-diagnostics")) o->render_diagnostics = TRUE;
        else if (!wcscmp(a, L"--va-watch")) o->va_watch = TRUE;
        else if (!wcscmp(a, L"--crash-dumps")) o->crash_dumps = TRUE;
        else if (!wcscmp(a, L"--unit-order-trace")) o->unit_order_trace = TRUE;
        else if (!wcscmp(name, L"--tick-digest")) {
            o->digest_sites = 0;
            if (val && wcscmp(val, L"end") && (wcsncmp(val,L"sites:",6) ||
                !parse_uint(val+6,1,UINT32_MAX,&o->digest_sites))) {
                errsay(L"Expected --tick-digest, --tick-digest=end or --tick-digest=sites:N.\n"); return -1;
            }
            o->tick_digest = TRUE;
            o->tick_digest_end = val != NULL;
        } else {
            if (!val && i + 1 < argc && wcsncmp(argv[i + 1], L"--", 2)) val = argv[++i];
            if (!val) val = L"";
            if (!wcscmp(name, L"--workers")) {
                if (!parse_uint(val, 1, 16, &o->workers)) { errsay(L"--workers must be 1..16.\n"); return -1; }
            } else if (!wcscmp(name, L"--profile-site")) {
                uint32_t site;
                if (!parse_uint(val, 0, KNTWR_PROFILE_SITE_COUNT - 1, &site)) { errsay(L"--profile-site must be 0..%u.\n", KNTWR_PROFILE_SITE_COUNT - 1); return -1; }
                o->profile_site = site + 1;
            } else if (!wcscmp(name, L"--observe-seconds")) {
                if (!parse_uint(val, 0, 86400 * 7, &o->observe_s)) { errsay(L"--observe-seconds must be 0..604800.\n"); return -1; }
            } else if (!wcscmp(name, L"--inject-timeout")) {
                if (!parse_uint(val, 5, 3600, &o->inject_timeout_s)) { errsay(L"--inject-timeout must be 5..3600.\n"); return -1; }
            } else {
                wchar_t *path;
                if (!wcscmp(name, L"--game")) path = o->game;
                else if (!wcscmp(name, L"--replay")) path = o->replay;
                else if (!wcscmp(name, L"--receipt")) path = o->receipt;
                else if (!wcscmp(name, L"--tick-log")) path = o->tick_log;
                else if (!wcscmp(name, L"--timer-stream")) path = o->timer_stream;
                else if (!wcscmp(name, L"--sample-ring")) path = o->sample_stream;
                else { errsay(L"unknown option \"%ls\".\n", a); return -1; }
                if (!*val) { errsay(L"%ls needs a value.\n", name); return -1; }
                if (wcslen(val) >= MAXP) { errsay(L"%ls path is too long.\n", name); return -1; }
                if (path == o->timer_stream || path == o->sample_stream) {
                    const wchar_t *leaf = wcsrchr(val, L'\\'), *slash = wcsrchr(val, L'/');
                    if (!leaf || (slash && slash > leaf)) leaf = slash;
                    leaf = leaf ? leaf + 1 : val;
                    if (path == o->timer_stream && _wcsicmp(leaf, L"timers.ntt9")) {
                        errsay(L"--timer-stream PATH must end in timers.ntt9.\n"); return -1;
                    }
                    if (path == o->sample_stream && wcscmp(leaf, L"samples.nts1")) {
                        errsay(L"--sample-ring PATH must end in samples.nts1.\n"); return -1;
                    }
                }
                wcscpy_s(path, MAXP, val);
            }
        }
    }
    if ((o->unit_order_trace || o->tick_digest) && (!o->receipt[0] || wcslen(o->receipt) + 18 >= MAXP)) {
        errsay(L"%ls requires --receipt with room for the CSV suffix.\n",
               o->tick_digest ? L"--tick-digest" : L"--unit-order-trace");
        return -1;
    }
    if (o->exit_game_after_observe && !o->observe_s) {
        errsay(L"--exit-game-after-observe requires nonzero --observe-seconds.\n");
        return -1;
    }
    if (o->timer_stream[0] && !(o->mask & KNTWR_PROFILE)) {
        errsay(L"--timer-stream requires --profile.\n");
        return -1;
    }
    if (o->sample_stream[0] && (!(o->mask & KNTWR_PROFILE) || !o->receipt[0])) {
        errsay(L"--sample-ring requires --profile and --receipt.\n");
        return -1;
    }
    if (o->setup && (o->game[0] || o->validate_only || o->no_launch)) {
        errsay(L"--setup cannot be combined with --game, --check or --no-launch.\n");
        return -1;
    }
    if (o->render_diagnostics || (GetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", env, 2) == 1 && env[0] == L'1'))
        o->mask &= ~KNTWR_IMPOSTOR_STREAM_REUSE;
    if (GetEnvironmentVariableW(L"KNTWR_EFFECT_ELIGIBILITY_TRACE", env, 2) == 1 && env[0] == L'1')
        o->mask &= ~KNTWR_EFFECT_COMPACT;
    return 0;
}

/* Explicit --game wins. Otherwise the setup module resolves the folder: saved config
   first, then every Steam library, then - only for a real interactive launch - the IFileOpenDialog picker.  --check and
   --no-launch are automation modes: they never open the picker and fail fast in text instead. */
static BOOL choose_game_dir(Run *r)
{
    BOOL interactive = !g_redirected && !r->opt.validate_only && !r->opt.no_launch;
    if (r->opt.setup) {
        if (!kntwr_setup_pick(r->game_dir, MAXP)) {
            errsay(L"--setup: no game folder was selected (the folder picker was cancelled); nothing was saved.\n");
            return FALSE;
        }
        if (!resolve_game_dir(r->game_dir, r->game_dir)) {
            errsay(L"the selected game directory \"%ls\" is not usable.\n", r->game_dir);
            return FALSE;
        }
        return TRUE;
    }
    if (r->opt.game[0]) {
        trim_input(r->opt.game);
        if (!resolve_game_dir(r->opt.game, r->game_dir)) {
            errsay(L"game directory \"%ls\" does not exist.\n", r->opt.game);
            return FALSE;
        }
        return TRUE;
    }
    if (!kntwr_setup_locate(r->game_dir, MAXP, interactive)) {
        errsay(L"no Napoleon.exe game folder was found (tried the saved configuration, then every Steam library%ls).\n",
               interactive ? L"; the folder picker was cancelled" : L"");
        return FALSE;
    }
    if (!resolve_game_dir(r->game_dir, r->game_dir)) { /* normalize (quotes, trailing slashes, inner-file path) */
        errsay(L"the located game directory \"%ls\" is not usable.\n", r->game_dir);
        return FALSE;
    }
    return TRUE;
}

static void configure_runtime(Run *r)
{
    r->cfg.abi = KNTWR_ABI;
    r->cfg.size = sizeof r->cfg;
    r->cfg.enabled_mask = r->opt.mask;
    r->cfg.workers = r->opt.workers;
    r->cfg.poll_ms = 100;
    r->cfg.profile_site = r->opt.profile_site;
    r->cfg.loco_flags = KNTWR_LOCO_CLONE | KNTWR_LOCO_PARALLEL | KNTWR_LOCO_OWNED_SERVICES |
                        KNTWR_LOCO_QUIET | KNTWR_LOCO_GRID | KNTWR_LOCO_GRID_INCREMENTAL | KNTWR_LOCO_CW_WORKERS;
    r->cfg.collide_flags = KNTWR_COLLIDE_CONTACT_WORKERS;
    r->cfg.va_watch_flags = KNTWR_ARMY_SOLVER_MEMO | KNTWR_ALLOC_FIX | KNTWR_ARENA_RELEASE | KNTWR_MOUNTED_OFFICER |
                            (r->opt.va_watch ? KNTWR_VA_WATCH : 0u);
    r->cfg.army_solver_flags = KNTWR_ARMY_QUEUE_PACK | KNTWR_ARMY_QUEUE_SLOTS |
                               (r->opt.unit_order_trace ? KNTWR_UNIT_ORDER_TRACE : 0u);
    r->cfg.scheduling_flags = KNTWR_ARMY_SAMPLES |
                              (r->opt.attribution || r->opt.tick_log[0] ? KNTWR_ATTRIBUTION : 0u) |
                              (r->opt.render_diagnostics ? KNTWR_RENDER_DIAGNOSTICS : 0u) |
                              (r->opt.timer_stream[0] ? KNTWR_TIMER_STREAM : 0u) |
                              (r->opt.sample_stream[0] ? KNTWR_SAMPLE_STREAM : 0u);
    r->cfg.ai_ctrl_flags = KNTWR_AI_CTRL_HISTOGRAM | KNTWR_AI_CTRL_GEOMETRY | KNTWR_AI_CLAIM_ONCE | KNTWR_AI_TARGET_CULL;
    r->cfg.ai_prepass_flags = KNTWR_AI_POLY | KNTWR_AI_RECORD_TEST;
    r->cfg.gameplay_flags = KNTWR_DRAG_LADDER | KNTWR_LARGE_BATTLE |
                            (r->opt.crash_dumps ? KNTWR_CRASH_DUMPS : 0u);
}

/* Everything after console acquisition and argument parsing; wmain wraps it for the quiet-failure MessageBox. */
static int run_main(Run *r, int argc, wchar_t **argv)
{
    int pr, code;

    pr = parse_args(argc, argv, &r->opt);
    if (pr == 1) { usage(); return EXIT_OK; }
    if (pr == 2) { say(L"KNTWR " KNTWR_WIDE(KNTWR_VERSION) L"\n"); return EXIT_OK; }
    if (pr < 0) { say(L"Run KNTWR.exe --console --help for usage.\n"); return EXIT_USAGE; }
    if (r->opt.validate_only) g_ui_mute = TRUE; /* --check: read-only, never a dialog */
    configure_runtime(r);
    say(L"Effective config: mask=0x%08lX workers=%lu loco_flags=0x%08lX collide_flags=0x%08lX va_watch_flags=0x%08lX scheduling_flags=0x%08lX\n",
        (unsigned long)r->cfg.enabled_mask, (unsigned long)r->cfg.workers, (unsigned long)r->cfg.loco_flags,
        (unsigned long)r->cfg.collide_flags, (unsigned long)r->cfg.va_watch_flags, (unsigned long)r->cfg.scheduling_flags);
    say(L"  large battle: ON (multiplayer peers must match build and settings)\n"
        L"  AI controller histogram: %ls; geometry: %ls\n"
        L"  cavalry orbit: %ls; profile: %ls; attribution: %ls\n",
        r->cfg.ai_ctrl_flags & KNTWR_AI_CTRL_HISTOGRAM ? L"ON" : L"OFF",
        r->cfg.ai_ctrl_flags & KNTWR_AI_CTRL_GEOMETRY ? L"ON" : L"OFF",
        r->opt.mask & KNTWR_CAVALRY_ORBIT ? L"ON" : L"OFF", r->opt.mask & KNTWR_PROFILE ? L"ON" : L"OFF",
        attribution_enabled(r) ? L"ON" : L"OFF");
    say(L"  army solver: MEMO (kernel replaces the native flag=1 solver)\n"
        L"  alloc: FIX (zero-VA pathfinder subnode reclamation)\n"
        L"  mounted officer: ON (infantry-spacing radius)\n");
    say(L"  drag ladder: ON (GAMEPLAY change: files-per-row laddered at source, drag-out frontage snaps down to 60-file steps above 60 files; all multiplayer peers must use the same setting)\n");
    say(L"  wounded: OFF (0%%)\n");
    say(L"  crash dumps: %ls\n", r->cfg.gameplay_flags & KNTWR_CRASH_DUMPS ? L"ON (may cause hitches)" : L"OFF");
    if (r->opt.render_diagnostics) say(L"  render diagnostics: ON (non-image counters; timings include diagnostic overhead)\n");
    if (!(r->opt.mask & KNTWR_IMPOSTOR_STREAM_REUSE))
        say(L"  impostor stream reuse: OFF (%ls)\n", r->opt.render_diagnostics ? L"--render-diagnostics" : L"KNTWR_FRAME_PHASES=1");
    if (!(r->opt.mask & KNTWR_EFFECT_COMPACT))
        say(L"  effect compaction: OFF (KNTWR_EFFECT_ELIGIBILITY_TRACE=1)\n");

    if (r->opt.replay[0]) {
        wchar_t full[MAXP];
        DWORD n = GetFullPathNameW(r->opt.replay, MAXP, full, NULL), a;
        if (n == 0 || n >= MAXP || (a = GetFileAttributesW(full)) == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY)) {
            errsay(L"replay file \"%ls\" does not exist.\n", r->opt.replay);
            return EXIT_USAGE;
        }
        if (wcschr(full, L'"')) { errsay(L"replay path must not contain a double quote.\n"); return EXIT_USAGE; }
        wcscpy_s(r->opt.replay, MAXP, full);
    }

    if (!choose_game_dir(r)) return finish(r, EXIT_VALIDATE, L"no usable game directory");
    if (!validate_game(r)) return finish(r, EXIT_VALIDATE, L"unsupported or missing Napoleon.exe");
    if (!validate_runtime(r)) return finish(r, EXIT_VALIDATE, L"unusable runtime DLL");
    if ((r->opt.timer_stream[0] && !r->dll.timer_rva) || (r->opt.sample_stream[0] && !r->dll.sample_rva)) {
        errsay(L"A requested capture export is absent from the validated runtime DLL; no process was launched.\n");
        return finish(r, EXIT_VALIDATE, L"requested capture export absent");
    }
    if (r->opt.setup) {
        if (!kntwr_setup_save(r->game_dir)) {
            wchar_t cfg[MAXP];
            const wchar_t *where = kntwr_setup_config_path(cfg, MAXP) ? cfg : L"the configuration file";
            errsay(L"the game directory could not be saved to %ls.\n", where);
            return finish(r, EXIT_VALIDATE, L"validated, but the configuration could not be saved");
        }
        say(L"--setup: game directory validated and saved: %ls; nothing was started.\n", r->game_dir);
        return finish(r, EXIT_OK, L"setup saved");
    }
    if (r->opt.validate_only) {
        say(L"  game: %ls\n  workers: %lu\n  steam: %ls (%ls)\n", r->game_dir, (unsigned long)r->opt.workers,
            r->opt.steam ? L"on" : L"off", r->opt.steam ? L"SteamAppId 34030; --no-steam opts out" : L"--no-steam");
        if (r->opt.allow_concurrent) say(L"  concurrent: ALLOWED (a second game instance may run; timings are not comparable between concurrent runs)\n");
        if (r->opt.sample_stream[0]) say(L"  sampled context: requested (read-only validation; no output created)\n");
        say(L"Validation complete; nothing was started.\n");
        return finish(r, EXIT_OK, L"validated");
    }
    /* Remember the directory that just validated (explicit --game, saved config, Steam library or picker) so the next
       quiet double-click finds it.  Persistence failure is a warning for a launch (the game still runs) but fatal for
       --no-launch, whose whole job is to leave a working configuration behind. */
    if (!kntwr_setup_save(r->game_dir)) {
        wchar_t cfg[MAXP];
        const wchar_t *where = kntwr_setup_config_path(cfg, MAXP) ? cfg : L"the configuration file";
        errsay(L"the game directory could not be saved to %ls; it must be found again next run.\n", where);
        if (r->opt.no_launch) return finish(r, EXIT_VALIDATE, L"validated, but the configuration could not be saved");
    }
    if (r->opt.no_launch) {
        say(L"--no-launch: validation complete and the game directory saved; nothing was started.\n");
        return finish(r, EXIT_OK, L"validated (no launch)");
    }
    if (!r->opt.allow_concurrent && napoleon_running()) return finish(r, EXIT_CONFLICT, L"Napoleon.exe already running");

    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    if (!launch_game(r)) return finish(r, EXIT_LAUNCH, L"game launch failed");
    code = install_runtime(r);
    if (code != EXIT_OK) {
        if (code == EXIT_INSTALL || code == EXIT_LAUNCH) {
            note_game_exit(r);
            if (r->game_exited)
                say(L"The runtime is NOT active. The game has exited (exit status 0x%08lX%ls).\n", (unsigned long)r->game_exit,
                    exit_status_name(r->game_exit));
            else
                say(L"The runtime is NOT active. The game was left running without the runtime; close it manually if unwanted.\n");
        }
        if (r->remote_leaked) say(L"A remote thread timed out inside the game; its memory is intentionally retained until the game exits.\n");
        return finish(r, code, code == EXIT_INTERRUPTED ? L"interrupted before install" : L"runtime installation failed");
    }
    kntwr_timer_collector_init(&r->timer_stream, r->proc,
        r->dll.timer_rva ? r->dll_base + r->dll.timer_rva : 0u,
        r->opt.timer_stream, r->opt.timer_stream[0] != 0);
    kntwr_sample_collector_init(&r->sample_stream, r->proc,
        r->dll.sample_rva ? r->dll_base + r->dll.sample_rva : 0u,
        r->opt.sample_stream, r->opt.sample_stream[0] != 0);
    r->sample_stream.expected_image_base = r->exe_base;
    r->sample_stream.expected_runtime_base = r->dll_base;
    if (r->sample_stream.requested && !r->opt.timer_stream[0]) {
        uint8_t session[16];
        LARGE_INTEGER frequency;
        DWORD launcher = GetCurrentProcessId();
        memcpy(session, &r->pid, 4);
        memcpy(session + 4, &r->created, 8);
        memcpy(session + 12, &launcher, 4);
        if (!QueryPerformanceFrequency(&frequency) ||
            !kntwr_sample_collector_bind(&r->sample_stream, session, (uint64_t)frequency.QuadPart))
            return finish(r, EXIT_RECEIPT, L"sample session binding failed");
    }
    code = monitor(r);
    /* Requested game exit keeps safety hooks resident through native world
       destruction, then joins only the process launched by this invocation. */
    if (r->opt.exit_game_after_observe && code == EXIT_RUNTIME_FAILED && !r->game_exited && process_alive(r->proc))
        if (!close_guarded_game(r)) code = EXIT_GAME_STOP_FAILED;
    switch (code) {
    case EXIT_OK: return finish(r, code, r->game_exited ? L"all requested features were active; game exited" : L"all requested features active");
    case EXIT_NOT_ACTIVE: return finish(r, code, L"runtime armed but requested features never all active");
    case EXIT_RUNTIME_FAILED: return finish(r, code, L"runtime failed");
    case EXIT_INTERRUPTED: return finish(r, code, L"interrupted; runtime stopped");
    case EXIT_STOP_FAILED: return finish(r, code, L"interrupted; runtime stop failed");
    case EXIT_RECEIPT: return finish(r, code, L"live receipt write failed");
    case EXIT_GAME_STOP_FAILED: return finish(r, code, L"observation finished; launched game shutdown failed");
    default: return finish(r, code, L"runtime status unavailable");
    }
}

int wmain(int argc, wchar_t **argv)
{
    Run *r = &g_run;
    const BOOL no_args = argc <= 1;
    int i, code, console_mode = no_args ? 1 : 0; /* Double-click opens a console; other invocations retain inherited-terminal behavior. */

    /* Both flags are consumed here, before any console is acquired (a later flag wins). */
    for (i = 1; i < argc; ++i) {
        if (!wcscmp(argv[i], L"--console")) console_mode = 1;
        else if (!wcscmp(argv[i], L"--no-console")) console_mode = -1;
    }
    g_redirected = std_redirected(); /* sample before acquire_console can replace the caller's handles */
    acquire_console(console_mode);
    init_console();
    GetSystemTimePreciseAsFileTime(&r->t_start);
    code = run_main(r, argc, argv);
    /* Preserve readable errors for quiet interactive runs and double-click launches: an allocated console closes on exit.
       Attached terminals and redirected automation already retain the output; explicit --console keeps its existing behavior.
       Help is not a failure, and Ctrl+C is deliberate. */
    if (code != EXIT_OK && code != EXIT_INTERRUPTED && (console_mode <= 0 || no_args) && !g_redirected && !g_attached && !g_ui_mute) {
        wchar_t msg[MAXP];
        if (g_err_text[0]) _snwprintf_s(msg, MAXP, _TRUNCATE, L"%ls", g_err_text);
        else _snwprintf_s(msg, MAXP, _TRUNCATE, L"KNTWR failed (exit code %d). Run KNTWR.exe --console for details.\n", code);
        MessageBoxW(NULL, msg, L"KNTWR", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
    }
    return code;
}
