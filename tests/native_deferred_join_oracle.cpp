// --deferred-tick-join: pinned-image hook bytes plus pure owned-order FIFO policy. No game process is launched.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "kntwr_runtime.h"
#include "core/kntwr_deferred_join.h"

#pragma comment(lib,"bcrypt.lib")
using U = uint32_t;
using B = unsigned char;
namespace d = kntwr_deferred_join;
static_assert(sizeof(void*) == 4, "owned x86 oracle");
static U checks;
static void Require(bool ok, const char* what) {
    ++checks;
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", what); std::exit(1); }
}

static std::vector<B> MapStock(const char* path) {
    FILE* f = std::fopen(path, "rb");
    Require(f != nullptr, "open stock image");
    Require(!std::fseek(f, 0, SEEK_END), "seek stock image");
    const long n = std::ftell(f);
    Require(n > 0 && n < 256 * 1024 * 1024, "stock image size");
    std::rewind(f);
    std::vector<B> file(static_cast<size_t>(n));
    Require(std::fread(file.data(), 1, file.size(), f) == file.size(), "read stock image");
    std::fclose(f);

    BCRYPT_ALG_HANDLE alg = nullptr;
    B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, file.data(), static_cast<ULONG>(file.size()), digest, 32) == 0, "SHA stock image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, KNTWR_IMAGE_SHA256), "pinned stock image identity");

    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(file.data() + dos->e_lfanew);
    std::vector<B> image(nt->OptionalHeader.SizeOfImage, 0);
    std::memcpy(image.data(), file.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        std::memcpy(image.data() + sections[i].VirtualAddress, file.data() + sections[i].PointerToRawData,
                    std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    }
    return image;
}

struct Frame {
    std::vector<B> bytes;
    Frame() : bytes(d::kFrameCountOffset + 4, 0) {}
    B* Record(U i) { return bytes.data() + d::kFrameRecordsOffset + i * d::kRecordStride; }
    const B* Record(U i) const { return bytes.data() + d::kFrameRecordsOffset + i * d::kRecordStride; }
    U Count() const { U v; std::memcpy(&v, bytes.data() + d::kFrameCountOffset, 4); return v; }
    void Count(U v) { std::memcpy(bytes.data() + d::kFrameCountOffset, &v, 4); }
    U Length(U i) const { U v; std::memcpy(&v, Record(i) + d::kRecordPayload, 4); return v; }
    void Length(U i, U v) { std::memcpy(Record(i) + d::kRecordPayload, &v, 4); }
};

static Frame MakeFrame(const B* ids, U count) {
    Frame f;
    f.Count(count);
    for (U i = 0; i < count; ++i) {
        std::memset(f.Record(i), ids[i], 32);
        f.Length(i, 32);
    }
    return f;
}
static void ExpectRecord(const Frame& f, U i, B id, const char* what) {
    for (U j = 0; j < 32; ++j) Require(f.Record(i)[j] == id, what);
    Require(f.Length(i) == 32, "record payload length");
    for (U j = 32; j < 64; ++j) Require(f.Record(i)[j] == 0, "deep-copy does not retain source tail");
}

static void TestQueue() {
    d::OrderQueue q;
    Require(q.ShouldSkip(true, true, true, true, false), "ordinary skip");
    Require(!q.ShouldSkip(false, true, true, true, false), "feature off never skips");
    Require(!q.ShouldSkip(true, false, true, true, false), "sync gate never skips");
    Require(!q.ShouldSkip(true, true, false, true, false), "no pending task never skips");
    Require(!q.ShouldSkip(true, true, true, false, false), "completed tick never skips");
    Require(!q.ShouldSkip(true, true, true, true, true), "armed first call never skips");

    const B one[] = {11}, three[] = {22, 33, 44}, six[] = {101, 102, 103, 104, 105, 106};
    Frame a = MakeFrame(one, 1), b = MakeFrame(three, 3);
    Require(q.Stash(a.bytes.data()) && q.Size() == 1, "stash first frame");
    Require(q.Stash(b.bytes.data()) && q.Size() == 4, "stash second frame");
    std::memset(a.bytes.data(), 0xee, a.bytes.size());
    std::memset(b.bytes.data(), 0xee, b.bytes.size());

    Frame current = MakeFrame(six, 6);
    Require(q.Prepend(current.bytes.data()) == 2, "overflow prepends only capacity room");
    Require(current.Count() == 8 && q.Size() == 4, "overflow retains prepared records and queued remainder");
    const B expected[] = {11, 22, 101, 102, 103, 104, 105, 106};
    for (U i = 0; i < 8; ++i) ExpectRecord(current, i, expected[i], "oldest records precede shifted current records");
    Require(q.Prepend(current.bytes.data()) == 0, "uncommitted prepend is not reentrant");
    q.CommitPrepend(1); // Wrong commit token cannot consume a different number of records.
    Require(q.Size() == 4, "mismatched commit refused");
    q.CommitPrepend(2);
    Require(q.Size() == 2, "commit consumes exactly flushed records");

    Frame rest;
    Require(q.Prepend(rest.bytes.data()) == 2 && rest.Count() == 2, "remainder flushes next join");
    ExpectRecord(rest, 0, 33, "remainder oldest first");
    ExpectRecord(rest, 1, 44, "remainder ordering");
    q.CommitPrepend(2);
    Require(q.Size() == 0, "queue drains");

    Frame empty;
    Require(q.Stash(empty.bytes.data()) && q.Size() == 0, "empty frame stash is a no-op");
    Frame badCount;
    badCount.Count(d::kFrameCapacity + 1);
    Require(!q.Stash(badCount.bytes.data()), "malformed frame count refused");
    Frame badLength = MakeFrame(one, 1);
    badLength.Length(0, d::kRecordPayload + 1);
    Require(!q.Stash(badLength.bytes.data()) && q.Size() == 0, "malformed record length refused without partial stash");
    q.Clear();
    Require(q.Size() == 0, "clear queue");

    d::OrderQueue bound;
    const B eight[] = {1, 2, 3, 4, 5, 6, 7, 8};
    for (U i = 0; i < 4; ++i) {
        Frame full = MakeFrame(eight, 8);
        Require(bound.Stash(full.bytes.data()), "fill forced-join FIFO");
        Require(bound.ShouldSkip(true, true, true, true, false) == (i < 3), "skip below bound only");
    }
    Require(bound.Size() == 32 && bound.ForcedJoin(), "forced join arms at 32 records");
    U joins = 0;
    while (bound.Size()) {
        Frame joined;
        Require(bound.Prepend(joined.bytes.data()) == 8 && joined.Count() == 8, "forced join flushes eight");
        bound.CommitPrepend(8);
        ++joins;
        if (bound.Size()) Require(bound.ForcedJoin() && !bound.ShouldSkip(true, true, true, true, false),
                                  "forced join remains latched below 32 until drained");
    }
    Require(joins == 4 && !bound.ForcedJoin() && bound.ShouldSkip(true, true, true, true, false),
            "forced-join latch releases only when empty");
}

static void TestPatches(const std::vector<B>& image) {
    d::Patch gate, spawn;
    d::BuildPatches(0x400000, false, gate, spawn);
    const B gateStock[8] = {0x53, 0x55, 0x56, 0x8b, 0xf1, 0x57, 0x80, 0xbe};
    const B spawnStock[8] = {0x74, 0x1f, 0x8b, 0x8e, 0xd4, 0x81, 0x02, 0x00};
    Require(!std::memcmp(image.data() + d::kGateSite - 0x400000, gateStock, 8), "stock gate entry bytes");
    Require(!std::memcmp(image.data() + d::kSpawnGuardSite - 0x400000, spawnStock, 8), "stock spawn guard bytes");
    Require(!std::memcmp(gate.stock, gateStock, 8) && !std::memcmp(spawn.stock, spawnStock, 8), "stock patch expectations");
    Require(!std::memcmp(gate.bytes, gate.stock, 8) && !std::memcmp(spawn.bytes, spawn.stock, 8), "feature-off byte identity");
    Require(gate.span == 5 && spawn.span == 8, "whole-instruction displaced spans");

    std::vector<B> unchanged = image;
    d::BuildPatches(0x400000, false, gate, spawn);
    std::memcpy(unchanged.data() + d::kGateSite - 0x400000, gate.bytes, gate.span);
    std::memcpy(unchanged.data() + d::kSpawnGuardSite - 0x400000, spawn.bytes, spawn.span);
    Require(unchanged == image, "feature-off patches preserve every image byte");
    d::BuildPatches(0x400000, true, gate, spawn);
    Require(gate.bytes[0] == 0xe9 && spawn.bytes[0] == 0xe9, "enabled detours are rel32 jumps");
    Require(!std::memcmp(gate.bytes + 5, gateStock + 5, 3), "gate patch changes only five whole bytes");
    Require(spawn.bytes[5] == 0xcc && spawn.bytes[6] == 0xcc && spawn.bytes[7] == 0xcc, "spawn patch fills eight-byte store");
}

int main(int argc, char** argv) {
    Require(argc == 2, "usage: native_deferred_join_oracle STOCK_Napoleon.exe");
    const std::vector<B> image = MapStock(argv[1]);
    TestPatches(image);
    TestQueue();
    std::printf("PASS deferred tick join: %lu checks\n", static_cast<unsigned long>(checks));
    return 0;
}
