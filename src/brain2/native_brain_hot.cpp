#include "native_brain_hot.h"
#include "native_finalizer.h"
#include "native_brain_hot_dispatch.h"
#include "native_brain_hot_step.h"
#include "native_brain_hot_helpers.h"
#include "core/kntwr_entry_patch.h"
#include "kntwr_runtime.h"

#include <windows.h>
#include <string.h>

namespace kntwr_brain_hot {
namespace {
struct Site {
    U flag;
    U va;
    U span;
    uint8_t stock[10];
};

// Priority is finalizer, dispatch, step, modifier, helper, terrain. The full spans end on instruction boundaries;
// Swap8 compares/exchanges the first eight bytes and independently refuses a peer IP anywhere in each full span.
const Site g_sites[] = {
    {KNTWR_BRAIN_HOT_FINALIZER,0x819770u, 6,{0x83,0xec,0x34,0x53,0x8b,0xd9,0x56,0x57,0,0}},
    {KNTWR_BRAIN_HOT_DISPATCH, 0x585D10u,10,{0x56,0x57,0x8b,0xf9,0x8b,0xb7,0x64,0x02,0x00,0x00}},
    {KNTWR_BRAIN_HOT_STEP,     0x66CE00u, 6,{0x83,0xec,0x40,0x57,0x8b,0xf9,0x6a,0x20,0,0}},
    {KNTWR_BRAIN_HOT_MODIFIER, 0x602E00u, 7,{0x51,0x56,0x8b,0xf1,0x8b,0x46,0x04,0x8b,0,0}},
    {KNTWR_BRAIN_HOT_HELPER,   0x63C440u,10,{0x56,0x8b,0xf1,0x80,0xbe,0xec,0x00,0x00,0x00,0x01}},
    {KNTWR_BRAIN_HOT_TERRAIN,  0x64C5F0u, 7,{0x83,0xec,0x0c,0x8b,0x54,0x24,0x10,0x53,0,0}},
};
constexpr U kSiteCount = sizeof(g_sites)/sizeof(g_sites[0]);
constexpr U kInvalid = 0xFFFFFFFFu;

U g_imageBase;
U g_requested;
U g_installed;
U g_bound;
U g_bindFailMask;
U g_bindFailVa;
U g_installFailMask;
U g_installFailVa;
U g_rollbackRestoredMask;
U g_rollbackFailedMask;
U g_restoreOkMask;
U g_restoreFailMask;
U g_restoreFailVa;
U g_installAttempts;
U g_restoreAttempts;
uint8_t g_patches[kSiteCount][8];

U SiteVa(const Site& site) { return g_imageBase+(site.va-0x400000u); }
U VerifiedBytes(const Site& site) { return site.span<8 ? 8 : site.span; }

bool Readable(U address, U bytes) {
    MEMORY_BASIC_INFORMATION memory={};
    if (!VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(address)),&memory,sizeof(memory)) ||
        memory.State!=MEM_COMMIT || (memory.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return false;
    const U available=static_cast<U>(reinterpret_cast<uintptr_t>(memory.BaseAddress))+memory.RegionSize-address;
    return bytes<=available;
}

bool Executable(U address) {
    MEMORY_BASIC_INFORMATION memory={};
    if (!VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(address)),&memory,sizeof(memory)) ||
        memory.State!=MEM_COMMIT || (memory.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return false;
    const DWORD protect=memory.Protect&0xff;
    return protect==PAGE_EXECUTE || protect==PAGE_EXECUTE_READ || protect==PAGE_EXECUTE_READWRITE || protect==PAGE_EXECUTE_WRITECOPY;
}

bool ImageMapped(const Site& site) {
    if (!g_imageBase || !Readable(g_imageBase,sizeof(IMAGE_DOS_HEADER))) return false;
    const auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(static_cast<uintptr_t>(g_imageBase));
    if (dos->e_magic!=IMAGE_DOS_SIGNATURE || dos->e_lfanew<=0 ||
        static_cast<U>(dos->e_lfanew)>0x100000u ||
        g_imageBase>UINT32_MAX-static_cast<U>(dos->e_lfanew) ||
        !Readable(g_imageBase+dos->e_lfanew,sizeof(IMAGE_NT_HEADERS32))) return false;
    const auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS32*>(static_cast<uintptr_t>(g_imageBase+dos->e_lfanew));
    if (nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_I386 ||
        nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR32_MAGIC) return false;
    const U size=nt->OptionalHeader.SizeOfImage, rva=site.va-0x400000u;
    const U bytes=VerifiedBytes(site);
    if (rva>=size || bytes>size-rva || g_imageBase>UINT32_MAX-rva ||
        !Readable(SiteVa(site),bytes)) return false;
    MEMORY_BASIC_INFORMATION memory={};
    return VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(SiteVa(site))),&memory,sizeof(memory)) &&
           memory.AllocationBase==reinterpret_cast<void*>(static_cast<uintptr_t>(g_imageBase));
}

U Entry(unsigned index) {
    switch (index) {
    case 0: return kntwr_finalizer::NativeEntry();
    case 1: return kntwr_brain_hot_dispatch::Entry();
    case 2: return kntwr_brain_hot_step::Entry();
    case 3: return kntwr_brain_hot_helpers::ModifierEntry();
    case 4: return kntwr_brain_hot_helpers::AgentHelperEntry();
    case 5: return kntwr_brain_hot_helpers::TerrainEntry();
    default: return 0;
    }
}

void BindBody(unsigned index) {
    switch (index) {
    case 0: kntwr_finalizer::Bind(g_imageBase); break;
    case 1: kntwr_brain_hot_dispatch::Bind(g_imageBase); break;
    case 2: kntwr_brain_hot_step::Bind(g_imageBase); break;
    case 3:
    case 4:
    case 5: kntwr_brain_hot_helpers::Bind(g_imageBase); break;
    }
}

bool StockMatches(const Site& site) {
    return ImageMapped(site) && memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(SiteVa(site))),site.stock,VerifiedBytes(site))==0;
}

bool PatchMatches(const Site& site,unsigned index) {
    const auto* current=reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(SiteVa(site)));
    return ImageMapped(site) && memcmp(current,g_patches[index],8)==0 &&
           (site.span<=8 || memcmp(current+8,site.stock+8,site.span-8)==0);
}

void MakePatch(unsigned index,U entry) {
    memcpy(g_patches[index],g_sites[index].stock,8); // retain bytes outside the complete displaced instruction span
    g_patches[index][0]=0xE9;
    const U displacement=entry-(SiteVa(g_sites[index])+5u);
    memcpy(g_patches[index]+1,&displacement,4);
}

bool Swap(const Site& site,const uint8_t* from,const uint8_t* to) {
    const kntwr_entry_patch::Guard guard={};
    const ULONGLONG deadline=GetTickCount64()+5000;
    for (;;) {
        const auto* current=reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(SiteVa(site)));
        if (!ImageMapped(site) || memcmp(current,from,8) ||
            (site.span>8 && memcmp(current+8,site.stock+8,site.span-8))) return false;
        if (kntwr_entry_patch::Swap8(SiteVa(site),from,to,site.span,guard,[] {})) return true;
        if (GetTickCount64()>=deadline) return false;
        Sleep(1); // no peer remains frozen while an entry instruction drains
    }
}

U FailInstall(const Site* site) {
    if (site) {
        g_installFailMask|=site->flag;
        if (!g_installFailVa) g_installFailVa=SiteVa(*site);
        return SiteVa(*site);
    }
    g_installFailVa=kInvalid;
    return kInvalid;
}

U RestoreOne(unsigned index,bool rollback) {
    const Site& site=g_sites[index];
    if (!PatchMatches(site,index)) {
        if (rollback) g_rollbackFailedMask|=site.flag;
        else {
            g_restoreFailMask|=site.flag;
            if (!g_restoreFailVa) g_restoreFailVa=SiteVa(site);
        }
        return SiteVa(site);
    }
    if (!Swap(site,g_patches[index],site.stock)) {
        if (rollback) g_rollbackFailedMask|=site.flag;
        else {
            g_restoreFailMask|=site.flag;
            if (!g_restoreFailVa) g_restoreFailVa=SiteVa(site);
        }
        return SiteVa(site);
    }
    g_installed&=~site.flag;
    if (rollback) g_rollbackRestoredMask|=site.flag;
    else g_restoreOkMask|=site.flag;
    return 0;
}
} // namespace

bool Bind(U imageBase,U requested) {
    if (!imageBase || (requested&~KNTWR_BRAIN_HOT_MASK)) return false;
    g_requested=requested;
    if (g_bound && imageBase!=g_imageBase) {
        g_bindFailMask=requested;
        if (!g_bindFailVa) g_bindFailVa=imageBase;
        return false;
    }
    g_imageBase=imageBase;
    for (unsigned i=0;i<kSiteCount;++i) {
        if (!(requested&g_sites[i].flag) || (g_bound&g_sites[i].flag)) continue;
        if (!ImageMapped(g_sites[i])) {
            g_bindFailMask|=g_sites[i].flag;
            if (!g_bindFailVa) g_bindFailVa=SiteVa(g_sites[i]);
            return false;
        }
        BindBody(i);
        // The three helper entries share one immutable binding. Mark all three so later generations never Bind it again.
        if (i>=3) g_bound|=KNTWR_BRAIN_HOT_MODIFIER|KNTWR_BRAIN_HOT_HELPER|KNTWR_BRAIN_HOT_TERRAIN;
        else g_bound|=g_sites[i].flag;
        const U entry=Entry(i);
        if (!entry || !Executable(entry)) {
            g_bindFailMask|=g_sites[i].flag;
            if (!g_bindFailVa) g_bindFailVa=SiteVa(g_sites[i]);
        }
    }
    return !(g_bindFailMask&requested);
}

U Install(U requested) {
    ++g_installAttempts;
    g_requested=requested;
    g_installFailMask=g_installFailVa=g_rollbackRestoredMask=g_rollbackFailedMask=0;
    if (!requested || (requested&~KNTWR_BRAIN_HOT_MASK) || (requested&g_bound)!=requested ||
        (requested&g_bindFailMask) || g_installed) {
        if (g_installed) g_installFailMask=g_installed;
        return FailInstall(nullptr);
    }
    // Complete validation precedes publication: no entry is written when any body, mapping or stock span is wrong.
    for (unsigned i=0;i<kSiteCount;++i) {
        const Site& site=g_sites[i];
        if (!(requested&site.flag)) continue;
        const U entry=Entry(i);
        if (!entry || !Executable(entry) || !StockMatches(site)) return FailInstall(&site);
        MakePatch(i,entry);
    }
    for (unsigned i=0;i<kSiteCount;++i) {
        const Site& site=g_sites[i];
        if (!(requested&site.flag)) continue;
        if (!Swap(site,site.stock,g_patches[i])) {
            const U failure=FailInstall(&site);
            for (unsigned j=i;j--;) if (g_installed&g_sites[j].flag) RestoreOne(j,true);
            return failure;
        }
        g_installed|=site.flag;
    }
    return 0;
}

U Remove() {
    ++g_restoreAttempts;
    U first=0;
    for (unsigned i=kSiteCount;i--;) {
        if (!(g_installed&g_sites[i].flag)) continue;
        const U failure=RestoreOne(i,false);
        if (failure && !first) first=failure;
    }
    return first;
}

U InstalledMask() { return g_installed; }
U BoundMask() { return g_bound; }

void Snapshot(volatile U* words) {
    if (!words) return;
    for (unsigned i=0;i<WordCount;++i) words[i]=0;
    words[Version]=kVersion;
    words[Requested]=g_requested;
    words[Installed]=g_installed;
    words[Bound]=g_bound;
    words[BindFailMask]=g_bindFailMask;
    words[BindFailVa]=g_bindFailVa;
    words[InstallFailMask]=g_installFailMask;
    words[InstallFailVa]=g_installFailVa;
    words[RollbackRestoredMask]=g_rollbackRestoredMask;
    words[RollbackFailedMask]=g_rollbackFailedMask;
    words[RestoreOkMask]=g_restoreOkMask;
    words[RestoreFailMask]=g_restoreFailMask;
    words[RestoreFailVa]=g_restoreFailVa;
    words[InstallAttempts]=g_installAttempts;
    words[RestoreAttempts]=g_restoreAttempts;
    words[BoundImage]=g_imageBase;
}
} // namespace kntwr_brain_hot
