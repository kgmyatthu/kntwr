// Native producer/consumer regression oracle for packed visual-variant handles.
// The legacy side executes the original x86 truncation, pack, split and record-
// address instructions. The widened side calls the production implementation;
// this file deliberately has no second encoder or bit-layout model.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <process.h>
#include <vector>
#include "support/native_image_relocation.h"
#include "render/native_variant_identity.h"

namespace identity = kntwr_variant_identity;
namespace {
using B = uint8_t;
using U = uint32_t;
using H = uint16_t;
static_assert(sizeof(void*) == 4, "native x86 oracle");

B* image;
U delta;
U checks;

[[noreturn]] void Fail(const char* text) {
    std::fprintf(stderr, "FAIL native_variant_identity_oracle: %s\n", text);
    std::exit(1);
}
[[noreturn]] void ProductionFailure(U detail) {
    std::fprintf(stderr, "FAIL native_variant_identity_oracle: production hook refusal 0x%08x\n", detail);
    std::exit(1);
}
void Require(bool value, const char* text) {
    ++checks;
    if (!value) Fail(text);
}
template<class T> U A(T* value) { return static_cast<U>(reinterpret_cast<uintptr_t>(value)); }
B* At(U va) { return reinterpret_cast<B*>(static_cast<uintptr_t>(va + delta)); }
template<class T> T Get(const void* pointer, size_t offset) {
    T value; std::memcpy(&value, static_cast<const B*>(pointer) + offset, sizeof(value)); return value;
}
template<class T> void Put(void* pointer, size_t offset, T value) {
    std::memcpy(static_cast<B*>(pointer) + offset, &value, sizeof(value));
}

void Map(const char* path) {
    FILE* file = std::fopen(path, "rb"); Require(file != nullptr, "open pinned stock image read-only");
    Require(!std::fseek(file, 0, SEEK_END), "seek image");
    const long length = std::ftell(file); std::rewind(file);
    Require(length > 0 && length < 256 * 1024 * 1024, "bounded image size");
    std::vector<B> bytes(static_cast<size_t>(length));
    Require(std::fread(bytes.data(), 1, bytes.size(), file) == bytes.size(), "read image");
    std::fclose(file);
    BCRYPT_ALG_HANDLE algorithm = nullptr; B digest[32];
    Require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(algorithm, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32) == 0,
        "image SHA");
    BCryptCloseAlgorithmProvider(algorithm, 0);
    char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054"),
        "approved stock oracle identity");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    Require(nt->OptionalHeader.ImageBase == 0x400000, "preferred image base");
    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage,
        MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image != nullptr, "private image allocation"); delta = A(image) - 0x400000;
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
            std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
        reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta), "native image relocation");
}

void* Snippet(U va, U length) {
    B* code = static_cast<B*>(VirtualAlloc(nullptr, length + 1, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(code != nullptr, "native instruction snippet allocation");
    std::memcpy(code, At(va), length); code[length] = 0xc3;
    Require(FlushInstructionCache(GetCurrentProcess(), code, length + 1) != 0, "flush native instructions");
    return code;
}

// These thunks only establish the register inputs expected by the copied native
// instructions. Every truncation/address computation under test is in the PE.
__declspec(naked) U __cdecl AppendIndex(void*, void*) {
    __asm {
        push ebp
        mov ebp, [esp + 8]
        call dword ptr [esp + 12]
        pop ebp
        ret
    }
}
__declspec(naked) U __cdecl DedupIndex(U, void*) {
    __asm {
        push edi
        mov edi, [esp + 8]
        call dword ptr [esp + 12]
        pop edi
        ret
    }
}

// Enter the native dedup island with the stack/register frame established by
// its real prologue. The native EB D0, selector push, relocated pack call and
// native epilogue all execute; these thunks only synthesize that frame.
// ESP stays at the saved-EDI frame base. The native return slots are +0x20
// (early/primary) and +0x28 (late); RET 4/8 lands at the local label with
// the original thunk-entry ESP restored. CALL here would shift the frame.
__declspec(naked) U __cdecl DedupMintEarly(void*, void*, U, U) {
    __asm {
        sub esp, 0x28
        mov [esp], edi
        mov [esp + 4], esi
        mov [esp + 8], ebp
        mov [esp + 0x0c], ebx
        mov dword ptr [esp + 0x1c], 0
        mov eax, [esp + 0x2c]
        mov edx, [esp + 0x34]
        mov [esp + 0x24], edx
        mov ebp, [esp + 0x30]
        mov edi, [esp + 0x38]
        mov edx, offset dedup_early_return
        mov [esp + 0x20], edx
        jmp eax
    dedup_early_return:
        ret
    }
}
__declspec(naked) U __cdecl DedupMintPrimary(void*, void*, U, U) {
    __asm {
        sub esp, 0x2c
        mov [esp], edi
        mov [esp + 4], esi
        mov [esp + 8], ebp
        mov [esp + 0x0c], ebx
        mov dword ptr [esp + 0x1c], 0
        mov dword ptr [esp + 0x28], 0
        mov eax, [esp + 0x30]
        mov edx, [esp + 0x38]
        mov [esp + 0x24], edx
        mov ebp, [esp + 0x34]
        mov edi, [esp + 0x3c]
        mov edx, offset dedup_primary_return
        mov [esp + 0x20], edx
        jmp eax
    dedup_primary_return:
        ret
    }
}
__declspec(naked) U __cdecl DedupMintLate(void*, void*, U, U) {
    __asm {
        sub esp, 0x34
        mov [esp], edi
        mov [esp + 4], esi
        mov [esp + 8], ebp
        mov [esp + 0x0c], ebx
        mov dword ptr [esp + 0x24], 0
        mov dword ptr [esp + 0x30], 0
        mov eax, [esp + 0x38]
        mov edx, [esp + 0x40]
        // The late pack tail reads the decoded WORD local, not its raw handle.
        mov [esp + 0x10], edx
        mov [esp + 0x2c], edx
        mov ebp, [esp + 0x3c]
        mov edi, [esp + 0x44]
        mov edx, offset dedup_late_return
        mov [esp + 0x28], edx
        jmp eax
    dedup_late_return:
        ret
    }
}

// Run the complete native 1251EA0 entry, including its split, comparison loop,
// append/dedup branch, shared pack tail and RET 8. Only the caller's frame is
// synthesized. Its future body ESP B is entry ESP-0x28; poison B+0x10 before
// SplitHook writes the selector WORD, then observe both split locals on return.
__declspec(naked) U __cdecl InvokeLateRemint(void*, void*, U, U, U*) {
    __asm {
        sub esp, 0x34
        mov eax, [esp + 0x38]
        mov ecx, [esp + 0x3c]
        mov edx, [esp + 0x40]
        mov [esp + 0x2c], edx
        mov dword ptr [esp + 0x30], 0
        mov edx, [esp + 0x44]
        mov [esp + 0x10], edx
        mov dword ptr [esp + 0x14], 0xdeadbeef
        mov edx, offset late_remint_return
        mov [esp + 0x28], edx
        add esp, 0x28
        jmp eax
    late_remint_return:
        sub esp, 0x34
        mov ecx, [esp + 0x48]
        mov edx, [esp + 0x10]
        mov [ecx], edx
        mov edx, [esp + 0x14]
        mov [ecx + 4], edx
        add esp, 0x34
        ret
    }
}

__declspec(naked) U __cdecl RecordAddress(void*, U, void*) {
    __asm {
        push ebp
        mov ebp, [esp + 8]
        mov ecx, [esp + 12]
        call dword ptr [esp + 16]
        mov eax, ecx
        pop ebp
        ret
    }
}

// Resolve the production wrapper from an installed call site, then invoke the
// wrapper (not the following call-site control flow) with the native frame.
// The old selector slot contains 0x10000, invalid in stock mode; selector 58
// at the corrected slot with count zero remains valid.
__declspec(naked) void __cdecl InvokeAppendFirst(void*, void*, const void*, U) {
    __asm {
        sub esp, 0x44
        mov eax, [esp + 0x48]
        mov ecx, [esp + 0x4c]
        mov edx, [esp + 0x50]
        mov [esp], edx
        mov edx, 0x10000
        mov [esp + 0x24], edx
        mov edx, [esp + 0x54]
        mov [esp + 0x28], edx
        call eax
        add esp, 0x40
        ret
    }
}
__declspec(naked) void __cdecl InvokeAppendSecond(void*, void*, const void*, U) {
    __asm {
        sub esp, 0x44
        mov eax, [esp + 0x48]
        mov ecx, [esp + 0x4c]
        mov edx, [esp + 0x50]
        mov [esp], edx
        mov edx, 0x10000
        mov [esp + 0x30], edx
        mov edx, [esp + 0x54]
        mov [esp + 0x14], edx
        call eax
        add esp, 0x40
        ret
    }
}

// Enter the complete native 1252D70 getter with its one-argument, RET 4 ABI.
// The reserved frame contains its two future locals, native return address and
// handle argument. Only the caller frame is synthesized: the getter's prologue,
// installed split call, selector read and epilogue all execute in the mapped PE.
// Reclaim the locals before observing them, without changing the EAX result.
__declspec(naked) U __cdecl InvokeSelectorGetter(void*, U, U, U*) {
    __asm {
        sub esp, 0x10
        mov eax, [esp + 0x14]
        mov ecx, [esp + 0x18]
        mov edx, [esp + 0x1c]
        mov [esp], edx
        mov dword ptr [esp + 4], 0xdeadbeef
        mov edx, offset selector_getter_return
        mov [esp + 8], edx
        mov [esp + 12], ecx
        add esp, 8
        jmp eax
    selector_getter_return:
        sub esp, 0x10
        mov ecx, [esp + 0x20]
        mov edx, [esp]
        mov [ecx], edx
        mov edx, [esp + 4]
        mov [ecx + 4], edx
        add esp, 0x10
        ret
    }
}

// Both native entries are callee-clean: pack RET 8 and split RET 12.
using Pack = U (__stdcall*)(H, U);
using Split = void (__stdcall*)(U, H*, H*);
using InstalledSplit = void (__stdcall*)(U, H*, U*);
Pack native_pack;
Split native_split;
void* append_index;
void* dedup_index;
void* early_append_index;
void* early_dedup_index;
void* late_append_index;
void* late_dedup_index;
void* record_address;

U NativeRecordAddress(void* outer, U record) {
    return RecordAddress(outer, record, record_address);
}
identity::Parts NativeSplit(U handle) {
    H selector = 0, record = 0;
    native_split(handle, &selector, &record);
    return {selector, record};
}

using DedupMint = U (__cdecl*)(void*, void*, U, U);
struct DedupBlock {
    B* code;
    void* entry;
    DedupMint invoke;
};
DedupBlock MakeDedupBlock(U common, DedupMint invoke) {
    constexpr U size = 0x30;
    B* code = static_cast<B*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(code != nullptr, "native dedup block allocation");
    std::memcpy(code, At(common), size);
    Require(code[7] == 0xe8 && code[0x17] == 0xe8 && code[0x2e] == 0xeb && code[0x2f] == 0xd0,
        "native dedup block retains pack call and taken EB D0");
    const U displacement = A(native_pack) - A(code + 0x0c);
    Put<int32_t>(code, 8, static_cast<int32_t>(displacement));
    const U cleanupTarget = A(At(common + 0x1c)) + Get<U>(code, 0x18);
    Put<int32_t>(code, 0x18, static_cast<int32_t>(cleanupTarget - A(code + 0x1c)));
    Require(FlushInstructionCache(GetCurrentProcess(), code, size) != 0, "flush native dedup block");
    return {code, code + 0x2b, invoke};
}
U RunDedup(const DedupBlock& block, void* outer, U selector, U found) {
    return block.invoke(block.entry, outer, selector, found);
}
void FreeDedup(const DedupBlock& block) { VirtualFree(block.code, 0, MEM_RELEASE); }

struct PartRow { std::array<B, 0x2c> bytes{}; };
struct Subobject { std::array<B, 0xf0> bytes{}; };
struct Record { U reserved, capacity, count; Subobject* subobject; };
static_assert(sizeof(Record) == 0x10, "native variant record stride");
struct AppendVector { U reserved, capacity, count; Record* records; };
static_assert(sizeof(AppendVector) == 0x10, "native append vector layout");

struct Fixture {
    std::vector<Record> records = std::vector<Record>(120001);
    std::array<PartRow, 15> record31_rows{};
    std::array<PartRow, 14> record65567_rows{};
    Subobject record31_subobject{};
    Subobject record65567_subobject{};
    std::array<B, 0x70> outer{};

    Fixture() {
        records[31].capacity = records[31].count = static_cast<U>(record31_rows.size());
        records[31].subobject = &record31_subobject;
        records[65567].capacity = records[65567].count = static_cast<U>(record65567_rows.size());
        records[65567].subobject = &record65567_subobject;
        for (U i = 0; i < record31_rows.size(); ++i) {
            Put(record31_rows[i].bytes.data(), 0, 0x00310000u + i);
            Put(record31_rows[i].bytes.data(), 0x28, 0x71310000u + i);
        }
        for (U i = 0; i < record65567_rows.size(); ++i) {
            Put(record65567_rows[i].bytes.data(), 0, 0x0000ff1fu + i);
            Put(record65567_rows[i].bytes.data(), 0x28, 0x7100ff1fu + i);
        }
        Put(record31_subobject.bytes.data(), 0xe8, U(record31_rows.size()));
        Put(record31_subobject.bytes.data(), 0xec, A(record31_rows.data()));
        Put(record65567_subobject.bytes.data(), 0xe8, U(record65567_rows.size()));
        Put(record65567_subobject.bytes.data(), 0xec, A(record65567_rows.data()));
        Put(outer.data(), 0x68, A(records.data()));
    }
    void Count(U count) { Put(outer.data(), 0x64, count); }
    Record* Resolve(identity::Parts parts) {
        Require(parts.selector == 58, "consumer preserves selector 58");
        return reinterpret_cast<Record*>(NativeRecordAddress(outer.data(), parts.record));
    }
    Record* Resolve(identity::Mode mode, U handle, identity::Parts parts) {
        Record* native = Resolve(parts);
        U production = 0;
        Require(identity::Resolve(mode, handle, A(records.data()), static_cast<U>(records.size()), &production),
            "production resolve accepts an in-bounds record");
        Require(production == A(native), "production resolve agrees with native 16-byte record addressing");
        U rejected = 0x13579bdf;
        Require(!identity::Resolve(mode, handle, A(records.data()), parts.record, &rejected)
                && rejected == 0x13579bdf,
            "production resolve refuses an out-of-bounds record without writing");
        return native;
    }
    void FullRows(const Record& record, U count, U base) {
        Require(record.count == count && record.capacity == count, "consumer sees the complete part count");
        Require(record.subobject != nullptr, "consumer sees the selected subobject");
        Require(Get<U>(record.subobject->bytes.data(), 0xe8) == count, "subobject retains complete part count");
        const auto* rows = reinterpret_cast<const PartRow*>(Get<U>(record.subobject->bytes.data(), 0xec));
        for (U i = 0; i < count; ++i) {
            Require(Get<U>(rows[i].bytes.data(), 0) == base + i, "full part-row leading identity");
            Require(Get<U>(rows[i].bytes.data(), 0x28) == 0x71000000u + base + i,
                "full 0x2c-byte part row remains intact");
        }
    }
};

U variant_source_selector;
// Fixture-owned virtual source boundary, with the native thiscall/RET 4 ABI.
// Empty input records take the real modifier's zero-row path, without allocation.
void* __fastcall EmptyVariantSource(void*, void*, U selector) {
    variant_source_selector = selector;
    return nullptr;
}

void CheckNativeLateRemint(bool large) {
    std::array<U, 0xec / sizeof(U)> vtable{};
    vtable[0xe8 / sizeof(U)] = A(&EmptyVariantSource);
    const U selector = large ? 0u : 58u;
    const U incoming = large ? 0x2000u : 0x0002003au;
    const U expected = large ? 0x1000u : 0x0001003au;
    for (bool dedup : {false, true}) {
        for (U poison : {0xdead5a5au, 0x1f2fa5a5u}) {
            Record records[3]{};
            records[0].count = 1; // Mismatches the empty transformed record.
            std::array<B, 0x70> outer{};
            Put(outer.data(), 0, A(vtable.data()));
            Put(outer.data(), 0x60, 3u); // No native vector growth/allocation.
            Put(outer.data(), 0x64, dedup ? 2u : 1u);
            Put(outer.data(), 0x68, A(records));
            U locals[2]{};
            variant_source_selector = 0xffffffffu;
            const U reminted = InvokeLateRemint(At(0x1251ea0), outer.data(), incoming, poison, locals);
            Require(reminted == expected,
                dedup ? "complete native late dedup remints incoming record 2 to existing record 1"
                      : "complete native late append remints incoming record 2 to new record 1");
            Require(variant_source_selector == selector,
                "native late producer uses the decoded selector for its virtual source call");
            Require(locals[0] == ((poison & 0xffff0000u) | selector)
                    && locals[1] == (large ? 2u : 0xdead0002u),
                "native late split preserves poisoned selector bytes and each mode's record-write width");
            Require(Get<U>(outer.data(), 0x64) == 2 && records[1].capacity == 0
                    && records[1].count == 0 && records[1].subobject == nullptr,
                dedup ? "native late dedup leaves its existing record and vector count unchanged"
                      : "native late append guard admits the logical selector before the native append");
        }
    }
}

void VerifyWide(Fixture& fixture, U record) {
    const identity::MintResult appended = identity::MintAppend(identity::Mode::large, 58, record);
    Require(appended.ok && appended.record == record, "large append mint retains the full record index");
    const identity::MintResult found = identity::MintDedup(identity::Mode::large, 58, record);
    Require(found.ok && found.record == record && found.handle == appended.handle,
        "large dedup mint retains the same full record identity");
    const identity::Parts parts = identity::Decode(identity::Mode::large, appended.handle);
    Require(parts.record == record && parts.selector == 58, "large decode round-trips selector and record");
    const Record* resolved = fixture.Resolve(identity::Mode::large, appended.handle, parts);
    Require(resolved == &fixture.records[record], "native record-address instructions resolve the full index");
    Require(resolved != &fixture.records[31], "high record never aliases legacy record 31");
    if (record == 65567) fixture.FullRows(*resolved, 14, 0x0000ff1fu);
}

void CheckEncodingBoundaries() {
    const auto stock = identity::GetLimits(identity::Mode::stock);
    const auto large = identity::GetLimits(identity::Mode::large);
    Require(stock.max_record == 65535 && stock.max_selector == 65535, "stock limits remain the legacy 16+16 layout");
    Require(large.max_record >= 120000 && large.max_selector >= 58, "large limits cover the live capacity case");
    Require(stock.invalid_handle == large.invalid_handle, "both modes reserve the same invalid handle");
    Require(!identity::IsValid(identity::Mode::stock, stock.invalid_handle), "stock invalid sentinel is not a record");
    Require(!identity::IsValid(identity::Mode::large, large.invalid_handle), "large invalid sentinel is not a record");

    for (identity::Mode mode : {identity::Mode::stock, identity::Mode::large}) {
        const auto limits = identity::GetLimits(mode);
        U handle = 0x13579bdf;
        Require(identity::Encode(mode, {limits.max_selector, 0}, &handle) && identity::IsValid(mode, handle),
            "maximum supported selector is encodable");
        Require(identity::Decode(mode, handle).selector == limits.max_selector, "maximum selector round-trips");
        Require(identity::Encode(mode, {0, limits.max_record}, &handle) && identity::IsValid(mode, handle),
            "maximum supported record is encodable");
        Require(identity::Decode(mode, handle).record == limits.max_record, "maximum record round-trips");
        handle = 0x13579bdf;
        Require(!identity::Encode(mode, {limits.max_selector + 1, 0}, &handle) && handle == 0x13579bdf,
            "selector overflow is refused before any narrowing write");
        Require(!identity::Encode(mode, {0, limits.max_record + 1}, &handle) && handle == 0x13579bdf,
            "record overflow is refused before any narrowing write");
        const identity::Parts invalid = identity::Decode(mode, limits.invalid_handle);
        Require(!identity::Encode(mode, invalid, &handle), "reserved sentinel cannot be minted as a valid handle");
        U address = 0x13579bdf;
        Require(!identity::Resolve(mode, limits.invalid_handle, 0x1000, 1, &address)
                && address == 0x13579bdf,
            "invalid sentinel is rejected before native record dereference");
        Require(identity::MintAppend(mode, 0, limits.max_record).ok,
            "append mint accepts the maximum representable record index");
        Require(!identity::MintAppend(mode, 0, limits.max_record + 1).ok,
            "append mint refuses the first overflowing record index");
        Require(!identity::MintAppend(mode, limits.max_selector, limits.max_record).ok
                && !identity::MintDedup(mode, limits.max_selector, limits.max_record).ok,
            "append and dedup both refuse to mint the reserved invalid sentinel");
    }
}

void CheckStockParity(Fixture& fixture) {
    for (U record : {0u, 31u, 65535u}) {
        const U expected = (record << 16) | 58u;
        U handle = 0;
        Require(identity::Encode(identity::Mode::stock, {58, record}, &handle) && handle == expected,
            "stock encode preserves exact legacy numeric handles");
        Require(native_pack(58, record) == handle, "stock production encode agrees with actual native pack");
        const auto decoded = identity::Decode(identity::Mode::stock, handle);
        const auto native = NativeSplit(handle);
        Require(decoded.record == native.record && decoded.selector == native.selector,
            "stock production decode agrees with actual native split");
        const auto appended = identity::MintAppend(identity::Mode::stock, 58, record);
        const auto found = identity::MintDedup(identity::Mode::stock, 58, record);
        Require(appended.ok && found.ok && appended.record == record && found.record == record
                && appended.handle == expected && found.handle == expected,
            "stock append and dedup preserve low-index parity");
        Require(fixture.Resolve(identity::Mode::stock, handle, decoded) == &fixture.records[record],
            "stock native and production lookup parity");
    }
    U handle = 0x2468ace0;
    Require(!identity::Encode(identity::Mode::stock, {58, 65536}, &handle) && handle == 0x2468ace0,
        "stock refuses record 65536 before truncation");
    Require(!identity::MintAppend(identity::Mode::stock, 58, 65536).ok,
        "stock append refuses the first unrepresentable new record");
    Require(!identity::MintDedup(identity::Mode::stock, 58, 65536).ok,
        "stock dedup refuses the first unrepresentable found record");
}

void CheckLegacyFailure(Fixture& fixture) {
    fixture.Count(65536);
    const U record65535 = AppendIndex(fixture.outer.data(), append_index);
    Require(record65535 == 65535, "native append boundary keeps record 65535");
    Require(NativeSplit(native_pack(58, record65535)).record == 65535, "native 65535 pack/split parity");

    fixture.Count(65537);
    const U record65536 = AppendIndex(fixture.outer.data(), append_index);
    Require(Get<U>(fixture.outer.data(), 0x64) == 65537 && record65536 == 0,
        "native 16-bit count load truncates new record 65536 to zero");
    Require(NativeSplit(native_pack(58, record65536)).record == 0,
        "native pack/split preserves that legacy 65536 wrap");

    fixture.Count(65568);
    const U appended = AppendIndex(fixture.outer.data(), append_index);
    Require(appended == 31, "actual native append truncates record 65567 to 31");
    const U appended_handle = native_pack(58, appended);
    const auto appended_parts = NativeSplit(appended_handle);
    Require(appended_handle == 0x001f003a && appended_parts.selector == 58 && appended_parts.record == 31,
        "actual native pack/split produces the dumped 001F003A identity");
    Record* wrong = fixture.Resolve(appended_parts);
    Require(wrong == &fixture.records[31] && wrong != &fixture.records[65567],
        "legacy native consumer selects record 31 instead of 65567");
    fixture.FullRows(*wrong, 15, 0x00310000u);
    fixture.FullRows(fixture.records[65567], 14, 0x0000ff1fu);

    const U found = DedupIndex(65567, dedup_index);
    Require(found == 31, "actual native dedup path independently truncates found index 65567 to 31");
    // Deliberately stage-local: the three-byte dedup snippets stop before EB D0.
    // native_pack executes only the relocation-free 12522A0 entry, not a copied call/branch.
    const U found_handle = native_pack(58, found);
    Require(found_handle == appended_handle,
        "independent native dedup and pack stages reproduce the same aliased handle");

    Require(AppendIndex(fixture.outer.data(), early_append_index) == 31,
        "1251C30 append independently reproduces the 65567-to-31 truncation");
    Require(DedupIndex(65567, early_dedup_index) == 31,
        "1251C30 dedup independently reproduces the 65567-to-31 truncation");
    Require(AppendIndex(fixture.outer.data(), late_append_index) == 31,
        "1251EA0 append independently reproduces the 65567-to-31 truncation");
    Require(DedupIndex(65567, late_dedup_index) == 31,
        "1251EA0 dedup independently reproduces the 65567-to-31 truncation");
}

void CheckNativeDedupProducers(Fixture& fixture) {
    DedupBlock blocks[] = {
        MakeDedupBlock(0x1251cd2, &DedupMintEarly),
        MakeDedupBlock(0x1251e70, &DedupMintPrimary),
        MakeDedupBlock(0x1251f44, &DedupMintLate),
    };
    for (const DedupBlock& block : blocks) {
        Require(RunDedup(block, fixture.outer.data(), 58, 65535) == 0xffff003a,
            "complete native dedup-to-pack path preserves record 65535");
        Require(RunDedup(block, fixture.outer.data(), 58, 65536) == 0x0000003a,
            "complete native dedup-to-pack path wraps record 65536 to zero");
        Require(RunDedup(block, fixture.outer.data(), 58, 65567) == 0x001f003a,
            "complete native dedup EB D0 and pack path aliases 65567 to 31");
        FreeDedup(block);
    }
}

void CheckNativeSelectorGetter() {
    for (U record : {65535u, 65536u, 65567u, 120000u}) {
        const U handle = native_pack(58, record);
        for (U poison : {0x1f2fa5a5u, 0xdead5a5au}) {
            U locals[2]{};
            const U selector = InvokeSelectorGetter(At(0x1252d70), handle, poison, locals);
            Require(selector == 58,
                "complete native 1252D70 getter returns exactly selector 58 with no stale upper bits");
            Require(locals[0] == (poison == 0x1f2fa5a5u ? 0x1f2f003au : 0xdead003au),
                "installed split preserves deliberately nonzero upper selector-slot bytes");
            Require(locals[1] == record,
                "native selector getter reaches the installed DWORD-record split for the full index");
        }
    }
}

void CheckLargeDedupProducers(Fixture& fixture) {
    Require(identity::Install(A(image), true) && identity::LargeSchema(),
        "production large schema installs for complete native dedup paths");
    CheckNativeSelectorGetter();
    CheckNativeLateRemint(true);
    DedupBlock blocks[] = {
        MakeDedupBlock(0x1251cd2, &DedupMintEarly),
        MakeDedupBlock(0x1251e70, &DedupMintPrimary),
        MakeDedupBlock(0x1251f44, &DedupMintLate),
    };
    for (U record : {65535u, 65536u, 65567u, 120000u}) {
        const identity::MintResult expected = identity::MintDedup(identity::Mode::large, 58, record);
        Require(expected.ok, "large native dedup expectation is representable");
        for (const DedupBlock& block : blocks) {
            Require(RunDedup(block, fixture.outer.data(), 58, record) == expected.handle,
                "patched native dedup EB D0 and pack hook retain the full record index");
        }
    }
    for (const DedupBlock& block : blocks) {
        Require(RunDedup(block, fixture.outer.data(), 0xdead003a, 65567) == 0x1001f03a,
            "native PackHook consumes exactly the low selector word and ignores poisoned upper bits");
    }
    struct LargeSplitCanary {
        H selector_before, selector, selector_after;
        U record_before, record, record_after;
    } split{0x1357, 0, 0x2468, 0x12345678, 0, 0x23456789};
    reinterpret_cast<InstalledSplit>(native_split)(0x1001f03a, &split.selector, &split.record);
    Require(split.selector_before == 0x1357 && split.selector == 58 && split.selector_after == 0x2468
            && split.record_before == 0x12345678 && split.record == 65567
            && split.record_after == 0x23456789,
        "large native split writes a WORD selector and DWORD record without touching adjacent canaries");
    Require(!identity::Restore() && identity::LastError() == 7 && identity::LargeSchema(),
        "large Restore refuses teardown with error 7 and keeps the schema resident");
    const identity::MintResult resident = identity::MintDedup(identity::Mode::large, 58, 65567);
    Require(resident.ok && resident.handle == 0x1001f03a, "resident wide dedup expectation remains exact");
    for (const DedupBlock& block : blocks) {
        Require(RunDedup(block, fixture.outer.data(), 58, 65567) == resident.handle,
            "native dedup and pack remain operational after refused large Restore");
    }
    for (const DedupBlock& block : blocks) FreeDedup(block);
    // Large schema is intentionally process-lifetime. Keep the private image
    // mapped until process exit so production's installed sites never dangle.
}


void* PatchedCallTarget(U va) {
    B* site = At(va);
    Require(site[0] == 0xe8, "installed append site is a direct call");
    const int32_t displacement = Get<int32_t>(site, 1);
    return site + 5 + displacement;
}

void CheckPatchedAppendWrappers() {
    identity::SetFailure(&ProductionFailure);
    Require(identity::Install(A(image), false) && !identity::LargeSchema(),
        "production stock schema installs on the pinned private image");
    void* first = PatchedCallTarget(0x1251cc4);
    Require(first == PatchedCallTarget(0x1251e62),
        "both early mints resolve to the production first append wrapper");
    void* second = PatchedCallTarget(0x1251f36);
    Require(second != first, "late mint resolves to its distinct stack-layout wrapper");
    CheckNativeLateRemint(false);

    Record storage[1]{};
    Record source{};
    AppendVector vector{0, 1, 0, storage};

    storage[0].capacity = storage[0].count = 0xdeadbeef;
    storage[0].subobject = reinterpret_cast<Subobject*>(static_cast<uintptr_t>(0xdeadbeef));
    InvokeAppendFirst(first, &vector, &source, 58);
    Require(vector.count == 1 && storage[0].capacity == 0
            && storage[0].count == 0 && storage[0].subobject == nullptr,
        "1251C30/1251DE0 wrapper reads selector at the corrected native stack slot");

    vector.count = 0;
    storage[0].capacity = storage[0].count = 0xdeadbeef;
    storage[0].subobject = reinterpret_cast<Subobject*>(static_cast<uintptr_t>(0xdeadbeef));
    InvokeAppendSecond(second, &vector, &source, 58);
    Require(vector.count == 1 && storage[0].capacity == 0
            && storage[0].count == 0 && storage[0].subobject == nullptr,
        "1251EA0 wrapper reads selector at its corrected deeper native stack slot");

    vector.count = 0;
    storage[0].capacity = storage[0].count = 0xdeadbeef;
    storage[0].subobject = reinterpret_cast<Subobject*>(static_cast<uintptr_t>(0xdeadbeef));
    InvokeAppendFirst(first, &vector, &source, 0xdead003a);
    Require(vector.count == 1 && storage[0].capacity == 0
            && storage[0].count == 0 && storage[0].subobject == nullptr,
        "first append wrapper ignores poisoned selector upper bits beside the invalid decoy slot");

    vector.count = 0;
    storage[0].capacity = storage[0].count = 0xdeadbeef;
    storage[0].subobject = reinterpret_cast<Subobject*>(static_cast<uintptr_t>(0xdeadbeef));
    InvokeAppendSecond(second, &vector, &source, 0xdead003a);
    Require(vector.count == 1 && storage[0].capacity == 0
            && storage[0].count == 0 && storage[0].subobject == nullptr,
        "second append wrapper ignores poisoned selector upper bits beside the invalid decoy slot");

    Require(native_pack(0xffff, 0xffff) == 0xffffffffu,
        "installed stock native pack preserves the exact legacy sentinel");
    struct StockSplitCanary {
        H selector_before, selector, selector_after;
        H record_before, record, record_after;
    } split{0x1357, 0, 0x2468, 0x369c, 0, 0x57bd};
    native_split(0xffffffffu, &split.selector, &split.record);
    Require(split.selector_before == 0x1357 && split.selector == 0xffff && split.selector_after == 0x2468
            && split.record_before == 0x369c && split.record == 0xffff && split.record_after == 0x57bd,
        "stock native split preserves WORD/WORD ABI, sentinel values, and adjacent canaries");
    Require(identity::Restore() && identity::LastError() == 0,
        "stock wrapper probe restores every installed native site");
}

[[noreturn]] void RunStockPackFailFastChild(const char* image_path) {
    Map(image_path);
    native_pack = reinterpret_cast<Pack>(At(0x12522a0));
    identity::SetFailure(nullptr);
    Require(identity::Install(A(image), false) && !identity::LargeSchema(),
        "callback-free fail-fast child installs stock schema");
    (void)native_pack(58, 65536);
    Fail("callback-free native stock pack unexpectedly returned for record 65536");
}

[[noreturn]] void RunLargeDedupFailFastChild(const char* image_path) {
    Map(image_path);
    native_pack = reinterpret_cast<Pack>(At(0x12522a0));
    identity::SetFailure(nullptr);
    Require(identity::Install(A(image), true) && identity::LargeSchema(),
        "callback-free fail-fast child installs large schema");
    DedupBlock block = MakeDedupBlock(0x1251e70, &DedupMintPrimary);
    const identity::Limits limits = identity::GetLimits(identity::Mode::large);
    const identity::Parts reserved = identity::Decode(identity::Mode::large, limits.invalid_handle);
    Require(reserved.selector == limits.max_selector && reserved.record == limits.max_record,
        "large invalid handle decodes to the exact reserved selector and record");
    std::array<B, 0x28> outer{};
    (void)RunDedup(block, outer.data(), reserved.selector, reserved.record);
    Fail("callback-free native large dedup unexpectedly returned for the reserved handle parts");
}

void RequireFailFastChild(const char* executable, const char* image_path, const char* mode) {
    // Like the lifecycle harness, quote file paths for the Windows command line.
    // _spawnv joins argv entries without adding those quotes itself.
    std::vector<char> quoted_executable(std::strlen(executable) + 3);
    std::vector<char> quoted_image(std::strlen(image_path) + 3);
    std::snprintf(quoted_executable.data(), quoted_executable.size(), "\"%s\"", executable);
    std::snprintf(quoted_image.data(), quoted_image.size(), "\"%s\"", image_path);
    const char* child_argv[] = {quoted_executable.data(), mode, quoted_image.data(), nullptr};
    const intptr_t status = _spawnv(_P_WAIT, executable, child_argv);
    Require(status != -1, "fail-fast child process launches");
    Require(static_cast<U>(status) == 0xe0421200u,
        "callback-free native producer failure terminates with typed fail-fast exit code");
}

void CheckFailFastFallback(const char* executable, const char* image_path) {
    RequireFailFastChild(executable, image_path, "--fail-fast-stock-pack-child");
    RequireFailFastChild(executable, image_path, "--fail-fast-large-dedup-child");
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::strcmp(argv[1], "--fail-fast-stock-pack-child") == 0) {
        RunStockPackFailFastChild(argv[2]);
    }
    if (argc == 3 && std::strcmp(argv[1], "--fail-fast-large-dedup-child") == 0) {
        RunLargeDedupFailFastChild(argv[2]);
    }
    if (argc != 2) {
        std::fprintf(stderr, "usage: native_variant_identity_oracle Napoleon.exe\n");
        return 2;
    }
    Map(argv[1]);
    native_pack = reinterpret_cast<Pack>(At(0x12522a0));
    native_split = reinterpret_cast<Split>(At(0x1252270));
    append_index = Snippet(0x1251e67, 0x1251e70 - 0x1251e67);
    dedup_index = Snippet(0x1251e9b, 0x1251e9e - 0x1251e9b);
    early_append_index = Snippet(0x1251cc9, 0x1251cd2 - 0x1251cc9);
    early_dedup_index = Snippet(0x1251cfd, 0x1251d00 - 0x1251cfd);
    late_append_index = Snippet(0x1251f3b, 0x1251f44 - 0x1251f3b);
    late_dedup_index = Snippet(0x1251f6f, 0x1251f72 - 0x1251f6f);
    record_address = Snippet(0x1251ee5, 0x1251eeb - 0x1251ee5);

    Fixture fixture;
    CheckLegacyFailure(fixture);
    CheckNativeDedupProducers(fixture);
    CheckStockParity(fixture);
    CheckEncodingBoundaries();
    for (U record : {65535u, 65536u, 65567u, 119999u, 120000u}) VerifyWide(fixture, record);
    const auto first_mint = identity::MintDedup(identity::Mode::large, 58, 65567);
    const auto selector_mint = identity::MintDedup(identity::Mode::large, 59, 65567);
    const auto record_mint = identity::MintDedup(identity::Mode::large, 58, 65568);
    Require(first_mint.ok && selector_mint.ok && record_mint.ok,
        "adjacent large selector and record mints are supported");
    const U first = first_mint.handle;
    const U adjacent_selector = selector_mint.handle;
    const U adjacent_record = record_mint.handle;
    Require(first != adjacent_selector && first != adjacent_record && adjacent_selector != adjacent_record,
        "large handle namespace keeps adjacent selectors and records distinct");

    CheckFailFastFallback(argv[0], argv[1]);
    CheckPatchedAppendWrappers();
    CheckLargeDedupProducers(fixture);

    VirtualFree(append_index, 0, MEM_RELEASE); VirtualFree(dedup_index, 0, MEM_RELEASE);
    VirtualFree(early_append_index, 0, MEM_RELEASE); VirtualFree(early_dedup_index, 0, MEM_RELEASE);
    VirtualFree(late_append_index, 0, MEM_RELEASE); VirtualFree(late_dedup_index, 0, MEM_RELEASE);
    VirtualFree(record_address, 0, MEM_RELEASE);
    // The final large Install intentionally owns the private image until exit.
    std::printf("PASS native variant identity: %u checks\n", checks);
    return 0;
}
