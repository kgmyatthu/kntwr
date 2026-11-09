// --snapshot-workers: pinned execute slot plus serial/pool/inline item-coverage oracle. No game process is launched.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include "kntwr_runtime.h"
#include "render/native_snapshot_workers.h"
#include "render/native_view_lifetime.h"

#pragma comment(lib, "bcrypt.lib")
namespace snapshot = kntwr_snapshot_workers;
using U = uint32_t;
using B = unsigned char;
static_assert(sizeof(void*) == 4, "owned x86 oracle");
static_assert(snapshot::kWords == KNTWR_SNAPSHOT_WORKERS_WORDS, "snapshot status ABI");

static U checks;
static void Require(bool ok, const char* what) {
    ++checks;
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", what); std::exit(1); }
}

struct Image { std::vector<B> bytes; U base; };
static void Span(size_t offset, size_t size, size_t length, const char* what) {
    Require(offset <= length && size <= length - offset, what);
}
template<class T> static const T* At(const std::vector<B>& bytes, size_t offset) {
    Span(offset, sizeof(T), bytes.size(), "PE structure bounds");
    return reinterpret_cast<const T*>(bytes.data() + offset);
}
static Image ReadImage(const char* path) {
    FILE* f = std::fopen(path, "rb");
    Require(f != nullptr, "open pinned image");
    Require(std::fseek(f, 0, SEEK_END) == 0, "seek pinned image");
    const long length = std::ftell(f);
    Require(length > 0 && length < 256 * 1024 * 1024, "pinned image size");
    std::rewind(f);
    std::vector<B> file(static_cast<size_t>(length));
    Require(std::fread(file.data(), 1, file.size(), f) == file.size(), "read pinned image");
    std::fclose(f);
    BCRYPT_ALG_HANDLE alg = nullptr;
    B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, file.data(), static_cast<ULONG>(file.size()), digest, 32) == 0, "SHA pinned image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(std::strcmp(hex, KNTWR_IMAGE_SHA256) == 0, "pinned image identity");
    const auto* dos = At<IMAGE_DOS_HEADER>(file, 0);
    Require(dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew >= 0, "DOS header");
    const auto* nt = At<IMAGE_NT_HEADERS32>(file, static_cast<size_t>(dos->e_lfanew));
    Require(nt->Signature == IMAGE_NT_SIGNATURE && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386, "x86 PE header");
    Require(nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
            nt->OptionalHeader.SizeOfImage > 0 && nt->OptionalHeader.SizeOfImage < 256 * 1024 * 1024, "mapped image size");
    Image image{std::vector<B>(nt->OptionalHeader.SizeOfImage, 0), nt->OptionalHeader.ImageBase};
    Span(0, nt->OptionalHeader.SizeOfHeaders, file.size(), "file header bounds");
    Span(0, nt->OptionalHeader.SizeOfHeaders, image.bytes.size(), "mapped header bounds");
    std::memcpy(image.bytes.data(), file.data(), nt->OptionalHeader.SizeOfHeaders);
    const size_t sections = static_cast<size_t>(dos->e_lfanew) + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                            nt->FileHeader.SizeOfOptionalHeader;
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto* section = At<IMAGE_SECTION_HEADER>(file, sections + i * sizeof(IMAGE_SECTION_HEADER));
        Span(section->PointerToRawData, section->SizeOfRawData, file.size(), "raw section bounds");
        Span(section->VirtualAddress, section->SizeOfRawData, image.bytes.size(), "mapped section bounds");
        if (section->SizeOfRawData)
            std::memcpy(image.bytes.data() + section->VirtualAddress, file.data() + section->PointerToRawData, section->SizeOfRawData);
    }
    return image;
}
static U ReadVa(const Image& image, U va) {
    Require(va >= image.base, "image VA lower bound");
    return *At<U>(image.bytes, static_cast<size_t>(va - image.base));
}
static void TestImage(const Image& image) {
    Require(image.base == 0x400000u, "preferred image base");
    Require(ReadVa(image, 0x01345364u) == 0x0073D920u, "snapshot task first virtual");
    Require(ReadVa(image, snapshot::kExecuteSlot) == snapshot::kExecuteVa, "snapshot execute is vtable slot +4");
    Require(ReadVa(image, 0x0134536Cu) == 0x0044A780u, "snapshot task third virtual");
    Require(ReadVa(image, 0x01345370u) == 0x0073D8C0u, "neighboring batch task first virtual");
    Require(ReadVa(image, 0x01345374u) == 0x0078BAC0u, "neighboring batch execute slot");
}

struct Item { U index; };
struct Task {
    U vtable, end, begin, grain, itemOwner, context, bits, divisor;
};
struct ItemOwner { U pad[3]; const U* items; };
struct Context { B bytes[0x294]; };
static_assert(offsetof(Task, end) == 4 && offsetof(Task, begin) == 8 && offsetof(Task, grain) == 12 &&
              offsetof(Task, itemOwner) == 16 && offsetof(Task, context) == 20 && offsetof(Task, bits) == 24,
              "native snapshot task layout");
static_assert(offsetof(ItemOwner, items) == 12, "native item table owner layout");

struct Observation {
    std::vector<std::atomic<U>> calls, wrong;
    std::vector<std::atomic<U>> bits;
    explicit Observation(size_t n) : calls(n), wrong(n), bits(n) { Reset(); }
    void Reset() {
        for (size_t i = 0; i < calls.size(); ++i) { calls[i] = 0; wrong[i] = 0; bits[i] = 0; }
    }
    std::vector<U> Values(size_t which) const {
        const std::vector<std::atomic<U>>& source = which == 0 ? calls : (which == 1 ? wrong : bits);
        std::vector<U> out(source.size());
        for (size_t i = 0; i < out.size(); ++i) out[i] = source[i].load();
        return out;
    }
};
struct Fixture {
    Task task = {};
    ItemOwner owner = {};
    Context context = {};
    std::vector<U> items;
    std::vector<Item> objects;
    std::vector<B> x, y;
    Observation observation;
    explicit Fixture(U count) : items(count), objects(count), x(count * 0xF0u), y(count * 0xFCu), observation(count) {
        for (U i = 0; i < count; ++i) {
            objects[i].index = i;
            items[i] = (i % 17u) ? static_cast<U>(reinterpret_cast<uintptr_t>(&objects[i])) : 0u;
        }
        owner.items = items.data();
        *reinterpret_cast<U*>(context.bytes + 0x28Cu) = static_cast<U>(reinterpret_cast<uintptr_t>(x.data()));
        *reinterpret_cast<U*>(context.bytes + 0x290u) = static_cast<U>(reinterpret_cast<uintptr_t>(y.data()));
        task.begin = 7;
        task.end = count;
        task.grain = 1;
        task.itemOwner = static_cast<U>(reinterpret_cast<uintptr_t>(&owner));
        task.context = static_cast<U>(reinterpret_cast<uintptr_t>(&context));
        task.bits = 0x7FC12345u; // a NaN payload: raw forwarding must not quiet or canonicalize it
    }
    U ExpectedCalls() const {
        U total = 0;
        for (U i = task.begin; i < task.end; ++i) if (items[i]) ++total;
        return total;
    }
};
static Fixture* fixture;
static U originalCalls;

static void __fastcall BodyHost(void* opaque, void*, void* x, void* y, U bits) {
    Item& item = *static_cast<Item*>(opaque);
    const U i = item.index;
    if (i >= fixture->observation.calls.size()) std::abort();
    fixture->observation.calls[i]++;
    const bool wrong = x != fixture->x.data() + i * 0xF0u || y != fixture->y.data() + i * 0xFCu || bits != fixture->task.bits;
    if (wrong) fixture->observation.wrong[i]++;
    fixture->observation.bits[i] = bits;
}
static void Reference(Task& task) {
    if (task.end <= task.begin || !task.itemOwner || !task.context) return;
    const ItemOwner& owner = *reinterpret_cast<const ItemOwner*>(static_cast<uintptr_t>(task.itemOwner));
    const Context& context = *reinterpret_cast<const Context*>(static_cast<uintptr_t>(task.context));
    const U xBase = *reinterpret_cast<const U*>(context.bytes + 0x28Cu);
    const U yBase = *reinterpret_cast<const U*>(context.bytes + 0x290u);
    if (!owner.items || !xBase || !yBase) return;
    for (U i = task.begin; i < task.end; ++i) {
        const U item = owner.items[i];
        if (item) BodyHost(reinterpret_cast<void*>(item), nullptr,
            reinterpret_cast<void*>(static_cast<uintptr_t>(xBase) + i * 0xF0u),
            reinterpret_cast<void*>(static_cast<uintptr_t>(yBase) + i * 0xFCu), task.bits);
    }
}
static U __fastcall OriginalHost(void* task, void*) {
    ++originalCalls;
    Reference(*static_cast<Task*>(task));
    return 0;
}
using Gate = U (__fastcall*)(void*, void*);
static Gate GateAddress() { return reinterpret_cast<Gate>(&snapshot::ExecuteGate); }

enum DispatchMode { DispatchParallel, DispatchInline };
static DispatchMode dispatchMode;
static U dispatchCalls;
static void __stdcall FakeDispatch(U user, U body, U chunks, void* ctx) {
    ++dispatchCalls;
    using Body = void (__fastcall*)(void*, U);
    const Body entry = reinterpret_cast<Body>(static_cast<uintptr_t>(body));
    if (dispatchMode == DispatchInline) {
        reinterpret_cast<ntw_pool*>(static_cast<uintptr_t>(user))->st_inline++;
        for (U chunk = 0; chunk < chunks; ++chunk) entry(ctx, chunk);
        return;
    }
    std::vector<std::thread> threads;
    for (U chunk = 0; chunk < chunks; ++chunk) threads.emplace_back([=] { entry(ctx, chunk); });
    for (std::thread& thread : threads) thread.join();
}
struct Expected {
    std::vector<U> calls, wrong, bits;
};
static Expected Capture(const Observation& observation) {
    return {observation.Values(0), observation.Values(1), observation.Values(2)};
}
static void Compare(const Expected& expected, const Observation& actual) {
    Require(expected.calls == actual.Values(0), "identical per-item invocation coverage");
    Require(expected.wrong == actual.Values(1), "identical X/Y/argument construction");
    Require(expected.bits == actual.Values(2), "raw argument bits preserved");
    for (U value : actual.Values(1)) Require(value == 0, "all body arguments match native formula");
}
static std::array<U, snapshot::kWords> Words() {
    std::array<U, snapshot::kWords> words;
    snapshot::Snapshot(words.data());
    return words;
}
static snapshot::Binding Binding(ntw_pool* pool) {
    snapshot::Binding binding = {};
    binding.dispatch = pool ? &FakeDispatch : nullptr;
    binding.pool = pool;
    binding.original = static_cast<U>(reinterpret_cast<uintptr_t>(&OriginalHost));
    binding.body = static_cast<U>(reinterpret_cast<uintptr_t>(&BodyHost));
    return binding;
}
static void TestAll(Fixture& f, ntw_pool& pool) {
    (void)pool;
    fixture = &f;
    f.observation.Reset();
    Reference(f.task);
    const Expected expected = Capture(f.observation);
    const U expectedItems = f.ExpectedCalls();

    dispatchMode = DispatchParallel;
    dispatchCalls = 0;
    originalCalls = 0;
    Require(snapshot::Start(Binding(&pool)), "start with pool dispatch");
    f.observation.Reset();
    Require(GateAddress()(&f.task, nullptr) == 0, "pool gate returns NULL continuation");
    Compare(expected, f.observation);
    Require(dispatchCalls == 1, "one pool dispatch for the task range");
    std::array<U, snapshot::kWords> words = Words();
    Require(words[0] == 1 && words[1] == 1 && words[10] == snapshot::kChunkItems && words[11] == 1,
            "installed snapshot receipt metadata");
    Require(words[2] == 1 && words[3] == expectedItems && words[4] == 4 && words[5] == 0 && words[6] == 0,
            "parallel dispatch, item and chunk counters");
    Require(words[12] == snapshot::kBodyVa && words[13] == snapshot::kExecuteVa && words[14] == snapshot::kExecuteSlot,
            "receipt pins body, execute and slot VAs");

    dispatchMode = DispatchInline;
    f.observation.Reset();
    Require(GateAddress()(&f.task, nullptr) == 0, "pool inline fallback returns NULL continuation");
    Compare(expected, f.observation);
    words = Words();
    Require(words[2] == 2 && words[3] == 2 * expectedItems && words[4] == 8 && words[5] == 1,
            "pool-reported inline execution covers every item and is counted");

    const U originalsBefore = originalCalls;
    Task empty = f.task;
    empty.end = empty.begin;
    f.observation.Reset();
    Require(GateAddress()(&empty, nullptr) == 0, "empty range returns native continuation");
    Require(originalCalls == originalsBefore + 1, "empty range falls through to pinned original");
    Task malformed = f.task;
    malformed.context = 0;
    Require(GateAddress()(&malformed, nullptr) == 0, "malformed range returns native continuation");
    Require(originalCalls == originalsBefore + 2, "malformed range falls through to pinned original");
    words = Words();
    Require(words[6] == 2 && words[2] == 2, "original fallbacks do not dispatch pool chunks");
    snapshot::Stop();

    dispatchCalls = 0;
    Require(snapshot::Start(Binding(nullptr)), "start without a pool uses inline fallback");
    f.observation.Reset();
    Require(GateAddress()(&f.task, nullptr) == 0, "no-pool inline gate returns NULL continuation");
    Compare(expected, f.observation);
    words = Words();
    Require(dispatchCalls == 0 && words[2] == 0 && words[3] == expectedItems && words[4] == 4 && words[5] == 1,
            "missing pool executes the whole range inline without dropping items");
    snapshot::Stop();

    f.observation.Reset();
    const U inactiveOriginals = originalCalls;
    Require(GateAddress()(&f.task, nullptr) == 0, "inactive gate returns original continuation");
    Compare(expected, f.observation);
    Require(originalCalls == inactiveOriginals + 1, "inactive gate calls pinned original exactly once");
}
namespace native_view = kntwr_native_view;
static U NativeAddress(const void* value) {
    return static_cast<U>(reinterpret_cast<uintptr_t>(value));
}
constexpr U kObsoleteMutationFailure = 0xD0D0110Cu;
constexpr U kReplacementMarker = 0xB16B00B5u;
struct MutationFatalReceipt {
    U detail = 0, live = 0, pins_released = 0, native_context_untouched = 0;
};
struct MutationFatalExpected {
    U model = 0, system = 0, context = 0;
    std::uint64_t generation = 0, system_generation = 0, retained_bytes = 0;
    bool replace_system = false;
};
static MutationFatalExpected mutationFatalExpected;
static std::atomic<bool> mutationFatalArmed{false};
static void NativeLifetimeFailure(U detail) {
    if (mutationFatalArmed.load()) {
        const auto& expected = mutationFatalExpected;
        MutationFatalReceipt receipt;
        receipt.detail = detail;
        native_view::Binding binding;
        native_view::Lease lease;
        if (binding.BindModel(expected.model) == native_view::Result::Live &&
            binding.Acquire(expected.context, lease) == native_view::Result::Live) {
            const auto& view = lease.Get();
            receipt.live = view.system == expected.system && view.generation != expected.generation &&
                (expected.replace_system ? view.system_generation != expected.system_generation :
                                           view.system_generation == expected.system_generation);
            receipt.native_context_untouched =
                *reinterpret_cast<const U*>(static_cast<uintptr_t>(view.context)) == kReplacementMarker &&
                *reinterpret_cast<const U*>(static_cast<uintptr_t>(view.system) + 0x28200u) == view.outer;
        }
        lease.Release();
        binding.Reset();
        receipt.pins_released = !expected.replace_system ||
            native_view::StorageBytes() < expected.retained_bytes;
        DWORD written = 0;
        if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &receipt, sizeof(receipt), &written, nullptr) ||
            written != sizeof(receipt)) ExitProcess(2);
        // Return to the REAL kernel Fail: RaiseFailFastException must still
        // terminate this isolated child. The observer never supplies success.
        return;
    }
    std::fprintf(stderr, "FAIL native lifetime kernel %08X\n", detail);
    std::exit(1);
}
struct NativeRegion {
    void* data;
    explicit NativeRegion(size_t bytes, void* desired = nullptr)
        : data(VirtualAlloc(desired, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) {
        Require(data && (!desired || data == desired), "allocate real native fixture at requested address");
    }
    ~NativeRegion() { if (data) VirtualFree(data, 0, MEM_RELEASE); }
    void Release() {
        Require(data && VirtualFree(data, 0, MEM_RELEASE), "release real native fixture allocation");
        data = nullptr;
    }
};
struct NativeSource {
    NativeRegion system;
    U model = 0;
    std::array<U, 0x74 / 4> outer{};
    explicit NativeSource(void* desired = nullptr) : system(0x29000, desired) {
        static_cast<U*>(system.data)[8 / 4] = NativeAddress(&model);
        native_view::StoreEmptySystem(Address());
        Require(static_cast<U*>(system.data)[0x28200 / 4] == 0, "constructor adapter performs native empty store");
    }
    U Address() const { return NativeAddress(system.data); }
    void Publish(const NativeRegion& context) {
        outer[0x1c / 4] = NativeAddress(&model);
        outer[0x70 / 4] = NativeAddress(context.data);
        native_view::StoreDisplay(Address(), NativeAddress(outer.data()));
        Require(static_cast<U*>(system.data)[0x28200 / 4] == NativeAddress(outer.data()),
                "display adapter performs native source store");
    }
    void End() {
        const U address = Address();
        const auto incarnation = native_view::RetireSystem(address);
        Require(incarnation != 0, "retire observed native system incarnation");
        system.Release();
        native_view::EndSystem(address, incarnation);
    }
};
static void TestConstructorModelAssociation() {
    Require(native_view::Start(&NativeLifetimeFailure), "start actual registry for constructor model association");
    NativeRegion system(0x29000);
    const U address = NativeAddress(system.data);
    Require(static_cast<U*>(system.data)[8 / 4] == 0, "authentic system constructor has no model at empty store");
    native_view::StoreEmptySystem(address);
    Require(static_cast<U*>(system.data)[0x28200 / 4] == 0, "early constructor performs the original empty display store");
    native_view::Binding unknownModel;
    Require(unknownModel.BindModel(0) == native_view::Result::Unobserved,
            "zero model is unknown even while the constructor's empty system is observed");
    U model = address; // the subsequently constructed model's real system backlink
    static_cast<U*>(system.data)[8 / 4] = NativeAddress(&model);
    NativeRegion context(4096);
    std::array<U, 0x74 / 4> outer{};
    outer[0x1c / 4] = NativeAddress(&model);
    outer[0x70 / 4] = NativeAddress(context.data);
    native_view::StoreDisplay(address, NativeAddress(outer.data()));
    Require(static_cast<U*>(system.data)[0x28200 / 4] == NativeAddress(outer.data()),
            "completed birth performs the original native display store");
    native_view::Binding binding;
    native_view::Lease lease;
    Require(unknownModel.Acquire(0, lease) == native_view::Result::Unobserved,
            "initially unknown zero-model binding cannot follow the completed model association");
    Require(binding.BindModel(NativeAddress(&model)) == native_view::Result::Live,
            "completed display birth associates the constructor's initially missing model");
    Require(binding.Acquire(NativeAddress(context.data), lease) == native_view::Result::Live &&
            lease.Get().system == address && lease.Get().model == NativeAddress(&model) &&
            lease.Get().outer == NativeAddress(outer.data()) && lease.Get().context == NativeAddress(context.data),
            "associated native model leases the exact authoritative completed display");
    lease.Release();
    {
        native_view::Mutation retirement;
        Require(retirement.Begin(address, NativeAddress(context.data), true), "retire constructor-model fixture context");
        context.Release();
    }
    const auto incarnation = native_view::RetireSystem(address);
    Require(incarnation != 0, "retire constructor-model fixture system");
    binding.Reset();
    system.Release();
    native_view::EndSystem(address, incarnation);
    Require(native_view::Stop() && !native_view::StorageBytes(), "constructor model association releases actual accounting");
}

static void TestPreDisplayModelAssociation() {
    Require(native_view::Start(&NativeLifetimeFailure), "start actual registry for pre-display model association");
    native_view::Binding binding;
    Require(binding.BindModel(1) == native_view::Result::Unobserved,
            "unobserved opaque model never bootstraps a native system");
    NativeRegion system(0x29000);
    const U address = NativeAddress(system.data);
    Require(static_cast<U*>(system.data)[8 / 4] == 0, "pre-display fixture observes the authentic early constructor order");
    native_view::StoreEmptySystem(address);
    U model = address;
    static_cast<U*>(system.data)[8 / 4] = NativeAddress(&model);
    Require(binding.BindModel(NativeAddress(&model)) == native_view::Result::Empty,
            "already observed empty system associates its subsequently assigned native model before any display birth");
    native_view::Lease empty;
    Require(binding.Acquire(0, empty) == native_view::Result::Empty &&
            empty.Get().system == address && empty.Get().model == NativeAddress(&model) &&
            !empty.Get().outer && !empty.Get().context &&
            empty.Get().system_generation && empty.Get().generation,
            "pre-display model leases a complete known-empty tuple without inventing a display");
    const auto systemGeneration = empty.Get().system_generation;
    const auto emptyGeneration = empty.Get().generation;
    NativeRegion context(4096);
    std::array<U, 0x74 / 4> outer{};
    outer[0x1c / 4] = NativeAddress(&model);
    outer[0x70 / 4] = NativeAddress(context.data);
    native_view::StoreDisplay(address, NativeAddress(outer.data()));
    native_view::Lease live;
    Require(binding.Acquire(NativeAddress(context.data), live) == native_view::Result::Live &&
            live.Get().system == address && live.Get().model == NativeAddress(&model) &&
            live.Get().outer == NativeAddress(outer.data()) && live.Get().context == NativeAddress(context.data) &&
            live.Get().system_generation == systemGeneration && live.Get().generation != emptyGeneration,
            "first completed display preserves the pre-display binding's system incarnation");
    Require(empty.Get().system == address && empty.Get().model == NativeAddress(&model) &&
            !empty.Get().outer && !empty.Get().context &&
            empty.Get().system_generation == systemGeneration && empty.Get().generation == emptyGeneration,
            "later display birth cannot mutate the held known-empty tuple");
    live.Release();
    empty.Release();
    {
        native_view::Mutation retirement;
        Require(retirement.Begin(address, NativeAddress(context.data), true), "retire pre-display model fixture context");
        context.Release();
    }
    const auto incarnation = native_view::RetireSystem(address);
    Require(incarnation != 0, "retire pre-display model fixture system");
    binding.Reset();
    system.Release();
    native_view::EndSystem(address, incarnation);
    Require(native_view::Stop() && !native_view::StorageBytes(), "pre-display model association releases actual accounting");
}

static void TestAdoptSelectedAlias() {
    Require(native_view::Start(&NativeLifetimeFailure), "start actual registry for authenticated owner alias selection");
    NativeSource source;
    source.model = source.Address();
    NativeRegion first(4096);
    NativeRegion second(4096);
    std::array<U, 0x74 / 4> oldOuter{};
    oldOuter[0x1c / 4] = NativeAddress(&source.model);
    oldOuter[0x70 / 4] = NativeAddress(first.data);
    native_view::StoreDisplay(source.Address(), NativeAddress(oldOuter.data()));
    native_view::Binding binding;
    Require(binding.BindModel(NativeAddress(&source.model)) == native_view::Result::Live,
            "bind the authenticated fixture's initial outer");
    native_view::Lease heldFirst;
    Require(binding.Acquire(NativeAddress(first.data), heldFirst) == native_view::Result::Live,
            "hold the original outer and context across replacement publication");
    const auto systemGeneration = heldFirst.Get().system_generation;
    const auto firstGeneration = heldFirst.Get().generation;
    source.Publish(second);
    native_view::Lease heldSecond;
    Require(binding.Acquire(0, heldSecond) == native_view::Result::Live &&
            heldSecond.Get().context == NativeAddress(second.data), "publish the replacement while the old alias remains alive");
    const auto secondGeneration = heldSecond.Get().generation;
    const auto bytes = native_view::StorageBytes();
    // The fixture owns both real native lifetimes. The old outer is healthy,
    // but is no longer selected by the authoritative source display slot.
    native_view::AdoptLive(source.Address(), NativeAddress(&source.model),
                           NativeAddress(oldOuter.data()), NativeAddress(first.data));
    native_view::Lease selected;
    Require(binding.Acquire(0, selected) == native_view::Result::Live &&
            selected.Get().system == source.Address() && selected.Get().model == NativeAddress(&source.model) &&
            selected.Get().outer == NativeAddress(source.outer.data()) && selected.Get().context == NativeAddress(second.data) &&
            selected.Get().system_generation == systemGeneration && selected.Get().generation == secondGeneration &&
            static_cast<U*>(source.system.data)[0x28200 / 4] == NativeAddress(source.outer.data()) &&
            native_view::StorageBytes() == bytes,
            "late adoption of still-live old alias cannot replace the selected tuple, epoch, source slot, or allocation accounting");
    Require(heldFirst.Get().system == source.Address() && heldFirst.Get().model == NativeAddress(&source.model) &&
            heldFirst.Get().outer == NativeAddress(oldOuter.data()) && heldFirst.Get().context == NativeAddress(first.data) &&
            heldFirst.Get().system_generation == systemGeneration && heldFirst.Get().generation == firstGeneration,
            "rejected old alias adoption preserves the held original tuple");
    selected.Release();
    heldSecond.Release();
    heldFirst.Release();
    {
        native_view::Mutation retirement;
        Require(retirement.Begin(source.Address(), NativeAddress(first.data), true), "retire old alias fixture context");
        first.Release();
    }
    {
        native_view::Mutation retirement;
        Require(retirement.Begin(source.Address(), NativeAddress(second.data), true), "retire selected alias fixture context");
        second.Release();
    }
    source.End();
    binding.Reset();
    Require(native_view::Stop() && !native_view::StorageBytes(), "selected alias fixture releases actual accounting");
}

static void TestSystemDeathAuthority() {
    Require(!native_view::Active(), "construct unobserved native system before lifetime observation");
    NativeSource source;
    source.model = source.Address();
    NativeRegion oldContext(4096);
    source.Publish(oldContext);
    const U address = source.Address(), oldModel = NativeAddress(&source.model);
    const U oldOuter = NativeAddress(source.outer.data()), oldContextAddress = NativeAddress(oldContext.data);
    Require(native_view::Start(&NativeLifetimeFailure), "start registry with an existing unobserved native system");
    native_view::Binding binding;
    Require(binding.BindModel(oldModel) == native_view::Result::Unobserved, "unobserved system has no fabricated model binding");
    DWORD protection = 0;
    Require(VirtualProtect(source.system.data, 0x29000, PAGE_NOACCESS, &protection),
            "make real SYSTEM allocation inaccessible to prove retirement is value-only");
    const auto death = native_view::RetireSystem(address);
    source.system.Release();
    native_view::EndSystem(address, death);
    void* deadPage = VirtualAlloc(reinterpret_cast<void*>(static_cast<uintptr_t>(address)),
                                 0x29000, MEM_RESERVE, PAGE_NOACCESS);
    Require(deadPage == reinterpret_cast<void*>(static_cast<uintptr_t>(address)),
            "reserve the actually freed SYSTEM address as inaccessible memory");
    source.system.data = deadPage;
    const auto retained = native_view::StorageBytes();
    // Assert before adoption so the old kernel reports its missing authority
    // directly, rather than crashing this oracle on the deliberate dead page.
    Require(death && retained, "unknown SYSTEM retirement persists value-only death authority after native free and EndSystem");
    native_view::AdoptLive(address, oldModel, oldOuter, oldContextAddress);
    Require(binding.BindModel(oldModel) == native_view::Result::Unobserved &&
            native_view::StorageBytes() == retained,
            "dead SYSTEM adoption cannot read inaccessible native memory, revive an ended incarnation, or allocate a replacement");
    Require(native_view::RetireSystem(address) == death, "repeated dead SYSTEM retirement retains its original death incarnation");
    Require(VirtualAlloc(deadPage, 0x29000, MEM_COMMIT, PAGE_READWRITE) == deadPage,
            "commit a genuine new native SYSTEM allocation at the retired address");
    native_view::StoreEmptySystem(address); // the actual constructor marker is the only rebirth authority
    U replacementModel = address;
    static_cast<U*>(source.system.data)[8 / 4] = NativeAddress(&replacementModel);
    NativeRegion replacementContext(4096);
    std::array<U, 0x74 / 4> replacementOuter{};
    replacementOuter[0x1c / 4] = NativeAddress(&replacementModel);
    replacementOuter[0x70 / 4] = NativeAddress(replacementContext.data);
    native_view::StoreDisplay(address, NativeAddress(replacementOuter.data()));
    native_view::Lease replacement;
    Require(binding.BindModel(NativeAddress(&replacementModel)) == native_view::Result::Live &&
            binding.Acquire(NativeAddress(replacementContext.data), replacement) == native_view::Result::Live &&
            replacement.Get().system == address && replacement.Get().model == NativeAddress(&replacementModel) &&
            replacement.Get().outer == NativeAddress(replacementOuter.data()) &&
            replacement.Get().context == NativeAddress(replacementContext.data) &&
            replacement.Get().system_generation != death && replacement.Get().generation,
            "real constructor at the reused address creates a distinct usable SYSTEM incarnation");
    replacement.Release();
    {
        native_view::Mutation retirement;
        Require(retirement.Begin(address, NativeAddress(replacementContext.data), true), "retire replacement death-authority fixture context");
        replacementContext.Release();
    }
    const auto replacementDeath = native_view::RetireSystem(address);
    Require(replacementDeath && replacementDeath != death, "replacement retirement cannot reuse old death authority");
    source.system.Release();
    native_view::EndSystem(address, replacementDeath);
    binding.Reset();
    oldContext.Release();
    Require(native_view::Stop() && !native_view::StorageBytes(), "full observer stop releases persistent death authority and actual accounting");
}

static void TestForeignContextReuse() {
    Require(native_view::Start(&NativeLifetimeFailure), "start actual registry for foreign address reuse");
    NativeSource selected;
    NativeRegion first(4096);
    selected.Publish(first);
    native_view::Binding binding;
    native_view::Lease lease;
    Require(binding.BindModel(NativeAddress(&selected.model)) == native_view::Result::Live,
            "bind selected native system before retirement");
    const U context = NativeAddress(first.data);
    Require(binding.Acquire(context, lease) == native_view::Result::Live, "lease initial context incarnation");
    const auto firstGeneration = lease.Get().generation;
    lease.Release();
    NativeSource foreign;
    {
        native_view::Mutation retirement;
        Require(retirement.Begin(selected.Address(), context, true), "retire selected context incarnation");
        first.Release();
    }
    NativeRegion replacement(4096, reinterpret_cast<void*>(static_cast<uintptr_t>(context)));
    foreign.Publish(replacement);
    Require(binding.Acquire(context, lease) == native_view::Result::Foreign && !lease.Get().context,
            "foreign live replacement outranks selected context tombstone without granting a lease");
    native_view::Binding foreignBinding;
    Require(foreignBinding.BindModel(NativeAddress(&foreign.model)) == native_view::Result::Live &&
            foreignBinding.Acquire(context, lease) == native_view::Result::Live &&
            lease.Get().generation > firstGeneration && lease.Get().system == foreign.Address(),
            "replacement has a distinct actual context and system incarnation");
    lease.Release();
    const auto selectedIncarnation = native_view::RetireSystem(selected.Address());
    Require(selectedIncarnation != 0 &&
            binding.Acquire(context, lease) == native_view::Result::Foreign,
            "selected system admission closure cannot hide authoritative foreign ownership");
    const U selectedAddress = selected.Address();
    selected.system.Release();
    native_view::EndSystem(selectedAddress, selectedIncarnation);
    Require(binding.Acquire(context, lease) == native_view::Result::Foreign &&
            binding.Acquire(0, lease) == native_view::Result::Retired,
            "ended selected system still routes foreign tasks but retires its producer");
    {
        native_view::Mutation retirement;
        Require(retirement.Begin(foreign.Address(), context, true), "retire authoritative foreign replacement");
        replacement.Release();
    }
    Require(binding.Acquire(context, lease) == native_view::Result::Retired,
            "foreign retirement is not confused with live foreign ownership");
    foreign.End();
    foreignBinding.Reset();
    binding.Reset();
    Require(native_view::Stop() && !native_view::StorageBytes(), "foreign reuse releases actual registry accounting");
}

// Only schedule a genuine kernel writer wait. Every intercepted Sleep and every
// rendezvous wait reaches the real OS; no admission, completion or OS result is supplied.
static U* NativeImport(const char* name) {
    auto* base = reinterpret_cast<B*>(GetModuleHandleW(nullptr));
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(
        base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    const auto directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!directory.VirtualAddress) return nullptr;
    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + directory.VirtualAddress);
    for (; descriptor->Name; ++descriptor) {
        if (!descriptor->OriginalFirstThunk) continue;
        auto* names = reinterpret_cast<IMAGE_THUNK_DATA32*>(base + descriptor->OriginalFirstThunk);
        auto* slots = reinterpret_cast<U*>(base + descriptor->FirstThunk);
        for (; names->u1.AddressOfData; ++names, ++slots) {
            if (IMAGE_SNAP_BY_ORDINAL32(names->u1.Ordinal)) continue;
            auto* entry = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + names->u1.AddressOfData);
            if (!std::strcmp(reinterpret_cast<char*>(entry->Name), name)) return slots;
        }
    }
    return nullptr;
}
static void ReplaceNativeImport(U* cell, U target) {
    DWORD before = 0, ignored = 0;
    Require(VirtualProtect(cell, sizeof(*cell), PAGE_READWRITE, &before) != 0,
            "open owned oracle import protection");
    InterlockedExchange(reinterpret_cast<volatile LONG*>(cell), static_cast<LONG>(target));
    Require(VirtualProtect(cell, sizeof(*cell), before, &ignored) != 0,
            "restore owned oracle import protection");
}
struct MutationSchedule {
    using SleepFunction = VOID (WINAPI*)(DWORD);
    U* cell = nullptr;
    U original = 0;
    SleepFunction sleep = nullptr;
    HANDLE reached = nullptr, resume = nullptr;
    std::atomic<U> thread{0}, parks{0}, errors{0};
    MutationSchedule();
    ~MutationSchedule();
};
static MutationSchedule* mutationSchedule;
static VOID WINAPI MutationWaitSleep(DWORD milliseconds) {
    auto& schedule = *mutationSchedule;
    schedule.sleep(milliseconds);
    if (milliseconds != 1 || GetCurrentThreadId() != schedule.thread.load() ||
        schedule.parks.fetch_add(1) != 0) return;
    if (!SetEvent(schedule.reached) ||
        WaitForSingleObject(schedule.resume, 5000) != WAIT_OBJECT_0) ++schedule.errors;
}
MutationSchedule::MutationSchedule() {
    cell = NativeImport("Sleep");
    Require(cell != nullptr, "actual native lifetime writer wait exposes its Sleep import");
    original = *cell;
    sleep = reinterpret_cast<SleepFunction>(static_cast<uintptr_t>(original));
    reached = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    resume = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Require(reached && resume, "create real mutation writer-wait rendezvous");
    mutationSchedule = this;
    ReplaceNativeImport(cell, NativeAddress(reinterpret_cast<void*>(&MutationWaitSleep)));
}
MutationSchedule::~MutationSchedule() {
    ReplaceNativeImport(cell, original);
    mutationSchedule = nullptr;
    Require(CloseHandle(reached) && CloseHandle(resume), "close actual mutation scheduling handles");
}
static void TestDuplicateContextObservationLease() {
    Require(native_view::Start(&NativeLifetimeFailure), "start actual registry for duplicate context observation");
    NativeSource source;
    NativeRegion context(4096), independent(4096);
    source.Publish(context);
    const U system = source.Address(), address = NativeAddress(context.data);
    native_view::Binding binding;
    native_view::Lease held;
    Require(binding.BindModel(NativeAddress(&source.model)) == native_view::Result::Live &&
            binding.Acquire(address, held) == native_view::Result::Live,
            "hold actual older native-context lease before another observation");
    const auto generation = held.Get().generation;
    const auto systemGeneration = held.Get().system_generation;

    // A context-local fix must not turn an unrelated B birth/retirement into
    // a system-wide drain of the still-held A lease.
    auto otherOuter = source.outer;
    otherOuter[0x70 / 4] = NativeAddress(independent.data);
    HANDLE published = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Require(published != nullptr, "create independent-context completion event");
    std::atomic<bool> otherBegan{false}, otherFreed{false};
    std::thread other([&] {
        native_view::StoreDisplay(system, NativeAddress(otherOuter.data()));
        {
            native_view::Mutation retirement;
            otherBegan.store(retirement.Begin(system, NativeAddress(independent.data), true));
            otherFreed.store(VirtualFree(independent.data, 0, MEM_RELEASE) != FALSE);
        }
        SetEvent(published);
    });
    Require(WaitForSingleObject(published, 5000) == WAIT_OBJECT_0,
            "unrelated B publication and retirement complete while older A lease remains held");
    other.join();
    Require(otherBegan.load() && otherFreed.load() &&
            static_cast<U*>(source.system.data)[0x28200 / 4] == NativeAddress(otherOuter.data()),
            "independent B really publishes and frees its own native allocation");
    independent.data = nullptr;
    Require(CloseHandle(published) != 0, "close independent-context completion event");

    // This is another real source-slot store of the SAME live allocation,
    // not an authoritative birth after retirement or an address-reuse fixture.
    native_view::StoreDisplay(system, NativeAddress(source.outer.data()));
    native_view::Lease latest;
    Require(binding.Acquire(address, latest) == native_view::Result::Live &&
            latest.Get().generation != generation &&
            latest.Get().system_generation == systemGeneration &&
            latest.Get().context == held.Get().context &&
            static_cast<U*>(source.system.data)[0x28200 / 4] == NativeAddress(source.outer.data()),
            "duplicate context store preserves distinct observations of the same live native allocation");
    latest.Release();

    MutationSchedule schedule;
    HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Require(completed != nullptr, "create duplicate-context retirement completion event");
    std::atomic<bool> began{false}, freed{false};
    std::thread retirement([&] {
        schedule.thread.store(GetCurrentThreadId());
        {
            native_view::Mutation mutation;
            began.store(mutation.Begin(system, address, true));
            // The real caller's native-free continuation must be unreachable
            // until every observation's lease on this allocation has drained.
            freed.store(VirtualFree(context.data, 0, MEM_RELEASE) != FALSE);
        }
        SetEvent(completed);
    });
    const HANDLE outcomes[] = {schedule.reached, completed};
    const DWORD outcome = WaitForMultipleObjects(2, outcomes, FALSE, 5000);
    Require(!freed.load(),
            "duplicate context observation must not hide the older lease and permit an early real native free");
    Require(outcome == WAIT_OBJECT_0 &&
            WaitForSingleObject(completed, 0) == WAIT_TIMEOUT,
            "duplicate-context retirement enters actual reader drain before returning to native free");
    held.Release();
    Require(SetEvent(schedule.resume) != 0, "release duplicate-context reader-drain rendezvous");
    Require(WaitForSingleObject(completed, 5000) == WAIT_OBJECT_0,
            "duplicate-context retirement completes after the older lease releases");
    retirement.join();
    Require(began.load() && freed.load() && !schedule.errors.load(),
            "releasing the older observation permits real native-context retirement and free");
    context.data = nullptr;
    Require(CloseHandle(completed) != 0, "close duplicate-context retirement completion event");
    binding.Reset();
    source.End();
    Require(native_view::Stop() && !native_view::StorageBytes(),
            "duplicate-context fixture releases actual registry accounting");
}

static void TestClosingContextAlias() {
    Require(native_view::Start(&NativeLifetimeFailure), "start closing-alias registry");
    NativeSource source;
    NativeRegion context(4096);
    source.Publish(context);
    const U system = source.Address(), address = NativeAddress(context.data);
    native_view::Binding binding;
    Require(binding.BindModel(NativeAddress(&source.model)) == native_view::Result::Live,
            "bind closing-alias model");
    native_view::Mutation owner;
    Require(owner.Begin(system, address, false), "close context admission for alias store");
    source.Publish(context);
    native_view::Lease lease;
    Require(binding.Acquire(address, lease) == native_view::Result::Retired,
            "alias born during Closing cannot bypass closed admission");
    owner.Finish();
    Require(binding.Acquire(address, lease) == native_view::Result::Live,
            "Closing alias admits leases when its shared gate reopens");
    {
        MutationSchedule schedule;
        HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Require(completed != nullptr, "create Closing-alias retirement completion");
        std::atomic<bool> began{false};
        std::thread retirement([&] {
            schedule.thread.store(GetCurrentThreadId());
            native_view::Mutation mutation;
            began.store(mutation.Begin(system, address, true));
            SetEvent(completed);
        });
        const HANDLE outcomes[] = {schedule.reached, completed};
        Require(WaitForMultipleObjects(2, outcomes, FALSE, 5000) == WAIT_OBJECT_0 &&
                WaitForSingleObject(completed, 0) == WAIT_TIMEOUT,
                "retirement drains a lease acquired through the reopened Closing alias");
        lease.Release();
        Require(SetEvent(schedule.resume) != 0 &&
                WaitForSingleObject(completed, 5000) == WAIT_OBJECT_0,
                "Closing-alias retirement completes only after alias lease release");
        retirement.join();
        Require(began.load() && !schedule.errors.load(), "Closing-alias retirement succeeds");
        Require(CloseHandle(completed) != 0, "close Closing-alias completion");
    }
    binding.Reset();
    source.End();
    Require(native_view::Stop() && !native_view::StorageBytes(), "reclaim Closing-alias registry");
}

static void TestContextAliasPinnedWaiter() {
    Require(native_view::Start(&NativeLifetimeFailure), "start pinned-alias-waiter registry");
    NativeSource source;
    NativeRegion context(4096);
    source.Publish(context);
    const U system = source.Address(), address = NativeAddress(context.data);
    native_view::Mutation owner;
    Require(owner.Begin(system, address, false), "own writer before alias waiter pins gate");
    {
        MutationSchedule schedule;
        std::atomic<bool> began{false};
        std::thread waiter([&] {
            schedule.thread.store(GetCurrentThreadId());
            native_view::Mutation mutation;
            began.store(mutation.Begin(system, address, true));
        });
        Require(WaitForSingleObject(schedule.reached, 5000) == WAIT_OBJECT_0,
                "retire waiter pins original gate before alias publication");
        source.Publish(context);
        owner.Finish();
        Require(SetEvent(schedule.resume) != 0, "resume waiter after alias publication");
        waiter.join();
        Require(began.load() && !schedule.errors.load(),
                "same-incarnation alias does not produce spurious D0110C in pinned waiter");
    }
    source.End();
    Require(native_view::Stop() && !native_view::StorageBytes(), "reclaim pinned-alias-waiter registry");
}

static void TestDistinctOuterContextAliases() {
    Require(native_view::Start(&NativeLifetimeFailure), "start distinct-outer-alias registry");
    NativeSource source;
    NativeRegion context(4096);
    source.Publish(context);
    const U address = NativeAddress(context.data);
    native_view::Binding binding;
    native_view::Lease first, second;
    Require(binding.BindModel(NativeAddress(&source.model)) == native_view::Result::Live &&
            binding.Acquire(address, first) == native_view::Result::Live,
            "lease first outer observation");
    const auto firstView = first.Get();
    auto otherOuter = source.outer;
    native_view::StoreDisplay(source.Address(), NativeAddress(otherOuter.data()));
    Require(binding.Acquire(address, second) == native_view::Result::Live &&
            first.Get().outer == NativeAddress(source.outer.data()) &&
            first.Get().generation == firstView.generation &&
            second.Get().outer == NativeAddress(otherOuter.data()) &&
            second.Get().generation != firstView.generation &&
            second.Get().system_generation == firstView.system_generation &&
            second.Get().context == firstView.context,
            "same-context leases retain their own distinct outer and observation generation");
    second.Release();
    {
        MutationSchedule schedule;
        HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Require(completed != nullptr, "create distinct-outer retirement completion");
        std::atomic<bool> began{false};
        std::thread retirement([&] {
            schedule.thread.store(GetCurrentThreadId());
            native_view::Mutation mutation;
            began.store(mutation.Begin(source.Address(), address, true));
            SetEvent(completed);
        });
        const HANDLE outcomes[] = {schedule.reached, completed};
        Require(WaitForMultipleObjects(2, outcomes, FALSE, 5000) == WAIT_OBJECT_0 &&
                WaitForSingleObject(completed, 0) == WAIT_TIMEOUT,
                "distinct outers sharing C drain the older outer lease through one gate");
        first.Release();
        Require(SetEvent(schedule.resume) != 0 &&
                WaitForSingleObject(completed, 5000) == WAIT_OBJECT_0,
                "distinct-outer retirement completes after older outer release");
        retirement.join();
        Require(began.load() && !schedule.errors.load(), "distinct-outer gate retirement succeeds");
        Require(CloseHandle(completed) != 0, "close distinct-outer completion");
    }
    binding.Reset();
    source.End();
    Require(native_view::Stop() && !native_view::StorageBytes(), "reclaim distinct-outer-alias registry");
}

static void TestSameThreadContextAliasMutation() {
    Require(native_view::Start(&NativeLifetimeFailure), "start same-thread-alias registry");
    NativeSource source;
    NativeRegion context(4096);
    source.Publish(context);
    *static_cast<U*>(context.data) = kReplacementMarker;
    native_view::Binding binding;
    native_view::Lease held;
    const U address = NativeAddress(context.data);
    Require(binding.BindModel(NativeAddress(&source.model)) == native_view::Result::Live &&
            binding.Acquire(address, held) == native_view::Result::Live,
            "hold same-thread older alias lease");
    const auto initial = held.Get();
    source.Publish(context);
    mutationFatalExpected = {NativeAddress(&source.model), source.Address(), address,
                             initial.generation, initial.system_generation, 0, false};
    mutationFatalArmed.store(true);
    native_view::Mutation mutation;
    (void)mutation.Begin(source.Address(), address, true);
    Require(false, "same-thread alias mutation must fail D01109 before returning");
}

static void TestAdoptOwnerLease() {
    Require(!native_view::Active(), "construct genuine native owner while observers are inactive");
    NativeSource source;
    source.model = source.Address();
    NativeRegion context(4096);
    source.Publish(context);
    const U address = source.Address(), contextAddress = NativeAddress(context.data);
    const U outer = NativeAddress(source.outer.data()), model = NativeAddress(&source.model);
    Require(native_view::Start(&NativeLifetimeFailure), "start registry after the native owner already exists");
    native_view::Binding binding;
    Require(binding.BindModel(model) == native_view::Result::Unobserved,
            "inactive native construction does not fabricate an observed binding");
    // The fixture owns the real system, model, outer, and context lifetimes.
    native_view::AdoptLive(address, model, outer, contextAddress);
    native_view::Lease held;
    Require(binding.BindModel(model) == native_view::Result::Live &&
            binding.Acquire(contextAddress, held) == native_view::Result::Live &&
            held.Get().system == address && held.Get().model == model &&
            held.Get().outer == outer && held.Get().context == contextAddress &&
            held.Get().system_generation && held.Get().generation &&
            static_cast<U*>(source.system.data)[0x28200 / 4] == outer,
            "authenticated owner adoption makes the previously unobserved binding usable without rewriting its native slot");
    const auto systemGeneration = held.Get().system_generation;
    MutationSchedule schedule;
    std::atomic<bool> returned{false}, contextFreed{false}, systemFreed{false};
    std::atomic<std::uint64_t> incarnation{0};
    std::thread retirement([&] {
        schedule.thread.store(GetCurrentThreadId());
        const auto token = native_view::RetireSystem(address);
        incarnation.store(token);
        contextFreed.store(VirtualFree(context.data, 0, MEM_RELEASE) != FALSE);
        systemFreed.store(VirtualFree(source.system.data, 0, MEM_RELEASE) != FALSE);
        native_view::EndSystem(address, token);
        returned.store(true);
    });
    Require(WaitForSingleObject(schedule.reached, 5000) == WAIT_OBJECT_0 && !returned.load(),
            "the adopted lease forces actual SYSTEM retirement into its real reader drain");
    native_view::Lease refused;
    Require(binding.Acquire(contextAddress, refused) == native_view::Result::Retired && !refused.Get().context,
            "retiring adopted binding cannot admit another native-context reader");
    Require(SetEvent(schedule.resume), "resume the real reader-drain scheduler");
    const auto deadline = GetTickCount64() + 5000;
    while (schedule.parks.load() < 2 && !returned.load() && GetTickCount64() < deadline) schedule.sleep(1);
    Require(schedule.parks.load() >= 2 && !returned.load() && !contextFreed.load() && !systemFreed.load() &&
            static_cast<U*>(source.system.data)[0x28200 / 4] == outer,
            "after scheduler release the held adopted lease still prevents real native frees and leaves the source slot untouched");
    held.Release();
    retirement.join();
    Require(returned.load() && contextFreed.load() && systemFreed.load() &&
            incarnation.load() == systemGeneration && !schedule.errors.load(),
            "releasing the adopted lease permits genuine native SYSTEM/context frees for the same incarnation");
    context.data = nullptr;
    source.system.data = nullptr;
    Require(binding.Acquire(contextAddress, refused) == native_view::Result::Retired &&
            !refused.Get().system && !refused.Get().context,
            "retired adopted binding supplies no readable native pointer after the actual allocations are freed");
    binding.Reset();
    Require(native_view::Stop() && !native_view::StorageBytes(), "adopted owner lease releases real registry accounting");
}

static void TestContendedMutationReplacement(bool replaceSystem, bool aliasBeforeRebirth = false) {
    Require(native_view::Start(&NativeLifetimeFailure), "start actual registry for contended mutation replacement");
    NativeSource firstSource;
    NativeRegion firstContext(4096);
    firstSource.Publish(firstContext);
    const U system = firstSource.Address(), context = NativeAddress(firstContext.data);
    native_view::Mutation owner;
    Require(owner.Begin(system, replaceSystem ? 0 : context, false), "acquire initial native mutation writer");
    const auto initial = owner.Get();
    const auto initialBytes = native_view::StorageBytes();
    {
        MutationSchedule schedule;
        std::thread waiter([&] {
            schedule.thread.store(GetCurrentThreadId());
            native_view::Mutation mutation;
            (void)mutation.Begin(system, replaceSystem ? 0 : context, true);
            // Mirror the existing caller's unconditional native-free continuation.
            // An obsolete operation must never return to this real OS free.
            VirtualFree(reinterpret_cast<void*>(static_cast<uintptr_t>(context)), 0, MEM_RELEASE);
        });
        Require(WaitForSingleObject(schedule.reached, 5000) == WAIT_OBJECT_0,
                "obsolete mutation really contends on the initial incarnation writer");
        if (aliasBeforeRebirth) firstSource.Publish(firstContext);
        std::uint64_t incarnation = 0;
        native_view::Mutation retirement;
        if (replaceSystem) {
            incarnation = native_view::RetireSystem(system);
            Require(incarnation == initial.system_generation, "nested system retirement retains original incarnation");
        } else {
            Require(retirement.Begin(system, context, true), "owning writer retires original context before replacement");
        }
        firstContext.Release();
        if (replaceSystem) {
            firstSource.system.Release();
            native_view::EndSystem(system, incarnation);
        }
        NativeRegion replacementContext(4096, reinterpret_cast<void*>(static_cast<uintptr_t>(context)));
        *static_cast<U*>(replacementContext.data) = kReplacementMarker;
        mutationFatalExpected = {0, system, context, initial.generation, initial.system_generation,
                                 0, replaceSystem};
        if (replaceSystem) {
            NativeSource replacementSource(reinterpret_cast<void*>(static_cast<uintptr_t>(system)));
            replacementSource.Publish(replacementContext);
            const auto retainedBytes = native_view::StorageBytes();
            Require(retainedBytes > initialBytes, "new system metadata coexists with retained original incarnation");
            owner.Finish();
            Require(native_view::StorageBytes() == retainedBytes,
                    "writer waiter pins initial system metadata until its obsolete operation is abandoned");
            mutationFatalExpected.model = NativeAddress(&replacementSource.model);
            mutationFatalExpected.retained_bytes = retainedBytes;
            mutationFatalArmed.store(true);
            Require(SetEvent(schedule.resume) != 0, "resume actual obsolete system writer wait");
            waiter.join();
            Require(false, "obsolete system mutation must fail fast before returning to native free");
        } else {
            firstSource.Publish(replacementContext);
            native_view::Binding binding;
            native_view::Lease lease;
            Require(binding.BindModel(NativeAddress(&firstSource.model)) == native_view::Result::Live &&
                    binding.Acquire(context, lease) == native_view::Result::Live &&
                    lease.Get().generation != initial.generation,
                    "new context publishes while old incarnation writer and waiter still exist");
            lease.Release();
            binding.Reset();
            retirement.Finish();
            owner.Finish();
            mutationFatalExpected.model = NativeAddress(&firstSource.model);
            mutationFatalArmed.store(true);
            Require(SetEvent(schedule.resume) != 0, "resume actual obsolete context writer wait");
            waiter.join();
            Require(false, "obsolete context mutation must fail fast before returning to native free");
        }
    }
}
static void TestObsoleteMutationChild(bool replaceSystem, bool aliasBeforeRebirth = false,
                                      bool sameThreadAlias = false) {
    std::array<wchar_t, 32768> path{};
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    Require(length && length < path.size(), "resolve actual oracle child executable");
    const std::wstring command = L"\"" + std::wstring(path.data()) +
        (sameThreadAlias ? L"\" --lifetime-same-thread-alias" :
         aliasBeforeRebirth ? L"\" --lifetime-alias-rebirth" :
         replaceSystem ? L"\" --lifetime-obsolete-system" : L"\" --lifetime-obsolete-context");
    std::vector<wchar_t> mutableCommand(command.begin(), command.end());
    mutableCommand.push_back(L'\0');
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    HANDLE read = nullptr, write = nullptr;
    Require(CreatePipe(&read, &write, &security, 0) != 0 &&
            SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0) != 0,
            "create real fatal-child evidence pipe");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = startup.hStdError = write;
    PROCESS_INFORMATION process{};
    Require(CreateProcessW(path.data(), mutableCommand.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                           nullptr, nullptr, &startup, &process) != 0,
            "start isolated actual-kernel obsolete-mutation child");
    Require(CloseHandle(write) != 0, "close parent copy of fatal-child pipe writer");
    const DWORD wait = WaitForSingleObject(process.hProcess, 10000);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, 3);
        WaitForSingleObject(process.hProcess, 5000);
    }
    Require(wait == WAIT_OBJECT_0, "actual obsolete-mutation child terminates within its bounded rendezvous");
    DWORD exitCode = 0, received = 0;
    Require(GetExitCodeProcess(process.hProcess, &exitCode) != 0, "observe real fatal-child exit status");
    MutationFatalReceipt receipt;
    const BOOL evidence = ReadFile(read, &receipt, sizeof(receipt), &received, nullptr);
    Require(CloseHandle(read) && CloseHandle(process.hThread) && CloseHandle(process.hProcess),
            "close actual fatal-child handles");
    Require(evidence && received == sizeof(receipt) &&
            receipt.detail == (sameThreadAlias ? 0xD0D01109u : kObsoleteMutationFailure) &&
            receipt.live && receipt.pins_released && receipt.native_context_untouched,
            "real fatal operation preserves live context and reports its exact failure detail");
    Require(exitCode == 0xC0000602u, "kernel reaches genuine STATUS_FAIL_FAST_EXCEPTION after its failure observer returns");
}
static void TestNativeLifetime() {
    TestSystemDeathAuthority();
    TestConstructorModelAssociation();
    TestAdoptSelectedAlias();
    TestAdoptOwnerLease();
    TestDuplicateContextObservationLease();
    TestClosingContextAlias();
    TestContextAliasPinnedWaiter();
    TestDistinctOuterContextAliases();
    TestObsoleteMutationChild(false, true);
    TestObsoleteMutationChild(false, false, true);
    TestPreDisplayModelAssociation();
    TestForeignContextReuse();
    TestObsoleteMutationChild(false);
    TestObsoleteMutationChild(true);
}

int main(int argc, char** argv) {
    if (argc == 2 && !std::strcmp(argv[1], "--lifetime-same-thread-alias")) {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        TestSameThreadContextAliasMutation();
        return 1;
    }
    if (argc == 2 && !std::strcmp(argv[1], "--lifetime-alias-rebirth")) {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        TestContendedMutationReplacement(false, true);
        return 1;
    }
    if (argc == 2 && (!std::strcmp(argv[1], "--lifetime-obsolete-context") ||
                      !std::strcmp(argv[1], "--lifetime-obsolete-system"))) {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        TestContendedMutationReplacement(!std::strcmp(argv[1], "--lifetime-obsolete-system"));
        return 1; // the real kernel fail-fast must terminate the child before this continuation
    }
    Require(argc == 2, "usage: native_snapshot_workers_oracle Napoleon.exe");
    TestImage(ReadImage(argv[1]));
    TestNativeLifetime();
    Fixture fixture(1031); // [7,1031): exactly four 256-item chunks, with null item holes
    ntw_pool pool = {};
    TestAll(fixture, pool);
    std::fprintf(stderr, "native_snapshot_workers_oracle: %u checks PASS\n", checks);
    return 0;
}
