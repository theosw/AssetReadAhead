#include "common/pe_utils.h"
#include "core/kernel_iat.h"
#include "core/player_locator.h"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace
{
    int g_failures = 0;

    void Check(bool cond, const char* expr, int line)
    {
        if (!cond) {
            std::cerr << "FAIL line " << line << ": " << expr << "\n";
            ++g_failures;
        }
    }
#define EXPECT(x) Check((x), #x, __LINE__)

    struct SyntheticPe
    {
        std::uint8_t* base = nullptr;
        std::size_t size = 0;
        std::uintptr_t textRva = 0x1000;
        std::uintptr_t rdataRva = 0x3000;
        std::uintptr_t dataRva = 0x5000;
        std::uintptr_t iatBaseRva = 0x3200;

        explicit SyntheticPe(std::size_t imgSize = 0x8000) : size(imgSize)
        {
            base = static_cast<std::uint8_t*>(VirtualAlloc(nullptr, imgSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            std::memset(base, 0, imgSize);

            auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
            dos->e_magic = IMAGE_DOS_SIGNATURE;
            dos->e_lfanew = 0x80;

            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
            nt->Signature = IMAGE_NT_SIGNATURE;
            nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
            nt->FileHeader.NumberOfSections = 3;
            nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
            nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
            nt->OptionalHeader.SizeOfImage = static_cast<DWORD>(imgSize);

            auto* sec = IMAGE_FIRST_SECTION(nt);
            auto setSec = [](IMAGE_SECTION_HEADER& s, const char* name, DWORD rva, DWORD vsz) {
                std::memset(&s, 0, sizeof(s));
                std::memcpy(s.Name, name, std::strlen(name));
                s.VirtualAddress = rva;
                s.Misc.VirtualSize = vsz;
                s.SizeOfRawData = vsz;
                s.PointerToRawData = rva;
            };
            setSec(sec[0], ".text", static_cast<DWORD>(textRva), 0x2000);
            setSec(sec[1], ".rdata", static_cast<DWORD>(rdataRva), 0x2000);
            setSec(sec[2], ".data", static_cast<DWORD>(dataRva), 0x2000);
        }

        ~SyntheticPe()
        {
            if (base) VirtualFree(base, 0, MEM_RELEASE);
        }

        void PopulateKernelImports(const std::vector<std::string>& funcNames, bool omitOft = false, bool addDelayLoad = false)
        {
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);

            const std::uintptr_t descRva = 0x3000;
            const std::uintptr_t iltRva = 0x3100;
            const std::uintptr_t iatRva = iatBaseRva;
            std::uintptr_t strCursor = 0x3400;

            auto writeStr = [&](const std::string& s) -> std::uintptr_t {
                const std::uintptr_t rva = strCursor;
                std::memcpy(base + rva, s.c_str(), s.size() + 1);
                strCursor += s.size() + 2;
                strCursor = (strCursor + 7) & ~static_cast<std::uintptr_t>(7);
                return rva;
            };

            const std::uintptr_t dllNameRva = writeStr("KERNEL32.dll");

            auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + descRva);
            desc[0].OriginalFirstThunk = omitOft ? 0 : static_cast<DWORD>(iltRva);
            desc[0].Name = static_cast<DWORD>(dllNameRva);
            desc[0].FirstThunk = static_cast<DWORD>(iatRva);

            auto* ilt = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + iltRva);
            auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + iatRva);

            for (std::size_t i = 0; i < funcNames.size(); ++i) {
                const std::uintptr_t ibnRva = strCursor;
                auto* ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + ibnRva);
                ibn->Hint = static_cast<WORD>(i);
                std::memcpy(ibn->Name, funcNames[i].c_str(), funcNames[i].size() + 1);
                strCursor += offsetof(IMAGE_IMPORT_BY_NAME, Name) + funcNames[i].size() + 2;
                strCursor = (strCursor + 7) & ~static_cast<std::uintptr_t>(7);

                ilt[i].u1.AddressOfData = ibnRva;
                iat[i].u1.Function = 0x7FF000001000ull + i * 0x100;
            }

            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = static_cast<DWORD>(descRva);
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;

            if (addDelayLoad) {
                const std::uintptr_t delayRva = 0x3080;
                auto* dd = reinterpret_cast<IMAGE_DELAYLOAD_DESCRIPTOR*>(base + delayRva);
                dd[0].DllNameRVA = static_cast<DWORD>(dllNameRva);
                nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress = static_cast<DWORD>(delayRva);
                nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size = sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) * 2;
            }
        }
    };

    void WriteRipLea(std::uint8_t* base, std::uintptr_t instrRva, std::uint8_t rex, std::uint8_t modrm, std::uintptr_t targetRva)
    {
        base[instrRva] = rex;
        base[instrRva + 1] = 0x8D;
        base[instrRva + 2] = modrm;
        const std::int32_t disp = static_cast<std::int32_t>(static_cast<std::int64_t>(targetRva) - static_cast<std::int64_t>(instrRva + 7));
        std::memcpy(base + instrRva + 3, &disp, sizeof(disp));
    }

    void TestIatHookRestoreAndReinstallChain()
    {
        const std::vector<std::string> kAll6 = {
            "CreateFileW", "CreateFileA", "CloseHandle", "ReadFile", "ReadFileEx", "SetFilePointerEx"
        };

        // 1. Happy path with PAGE_READONLY IAT page (verifying VirtualProtect flip + restore).
        SyntheticPe pe;
        pe.PopulateKernelImports(kAll6);
        DWORD oldProt = 0;
        EXPECT(VirtualProtect(pe.base + pe.rdataRva, 0x2000, PAGE_READONLY, &oldProt) != 0);

        ara::KernelIatHooker hooker;
        EXPECT(hooker.Initialize(pe.base, true));
        EXPECT(hooker.Resolution().ok);

        std::array<void*, 6> originals{};
        ara::KernelHookTargets targets{};
        for (std::size_t i = 0; i < 6; ++i) {
            targets.hooks[i] = reinterpret_cast<void*>(0x12340000ull + i * 0x10);
            targets.originals[i] = &originals[i];
        }
        EXPECT(hooker.Install(targets));
        EXPECT(hooker.IsHooked());

        for (std::size_t i = 0; i < 6; ++i) {
            EXPECT(originals[i] == reinterpret_cast<void*>(0x7FF000001000ull + i * 0x100));
            EXPECT(*hooker.Resolution().slots[i].iatSlot == targets.hooks[i]);
        }

        // Clean uninstall restores all 6 slots.
        EXPECT(hooker.Uninstall() == 0);
        EXPECT(!hooker.IsHooked());
        for (std::size_t i = 0; i < 6; ++i) {
            EXPECT(*hooker.Resolution().slots[i].iatSlot == originals[i]);
            EXPECT(!hooker.IsSlotHooked(static_cast<ara::KernelSlotId>(i)));
        }

        // 2. Critical regression test (C1/C2): simulate a 3rd-party plugin hooking slot 0 (CreateFileW) on top of us,
        //    calling Uninstall(), and THEN calling Install() again for Load 2!
        //    Slot 0 MUST stay chained with its immutable original (NOT capture thirdPartyHook -> zero recursion!).
        EXPECT(hooker.Install(targets));
        void* const orig0 = originals[0];
        void* thirdPartyHook = reinterpret_cast<void*>(0xDEADBEEFull);
        DWORD tmpProt = 0;
        EXPECT(VirtualProtect(hooker.Resolution().slots[0].iatSlot, sizeof(void*), PAGE_READWRITE, &tmpProt) != 0);
        *hooker.Resolution().slots[0].iatSlot = thirdPartyHook;
        VirtualProtect(hooker.Resolution().slots[0].iatSlot, sizeof(void*), tmpProt, &tmpProt);

        EXPECT(hooker.Uninstall() == 1);
        EXPECT(hooker.IsSlotHooked(ara::KernelSlotId::CreateFileW));
        EXPECT(*hooker.Resolution().slots[0].iatSlot == thirdPartyHook);
        for (std::size_t i = 1; i < 6; ++i) {
            EXPECT(*hooker.Resolution().slots[i].iatSlot == originals[i]);
            EXPECT(!hooker.IsSlotHooked(static_cast<ara::KernelSlotId>(i)));
        }

        // Second load Install(): MUST NOT overwrite originals[0] with thirdPartyHook or clobber slot 0!
        EXPECT(hooker.Install(targets));
        EXPECT(originals[0] == orig0);
        EXPECT(*hooker.Resolution().slots[0].iatSlot == thirdPartyHook);
        for (std::size_t i = 1; i < 6; ++i) {
            EXPECT(*hooker.Resolution().slots[i].iatSlot == targets.hooks[i]);
        }
        EXPECT(hooker.Uninstall() == 1);
        EXPECT(originals[0] == orig0);

        // 3. Optional slots: CreateFileA and ReadFileEx may be omitted without failing resolution!
        {
            SyntheticPe minimal;
            minimal.PopulateKernelImports({ "CreateFileW", "CloseHandle", "ReadFile", "SetFilePointerEx" });
            ara::KernelIatHooker minHooker;
            EXPECT(minHooker.Initialize(minimal.base, true));
            std::array<void*, 6> minOrig{};
            ara::KernelHookTargets minTargets{};
            for (std::size_t i = 0; i < 6; ++i) {
                minTargets.hooks[i] = reinterpret_cast<void*>(0x22340000ull + i * 0x10);
                minTargets.originals[i] = &minOrig[i];
            }
            EXPECT(minHooker.Install(minTargets));
            EXPECT(minHooker.Uninstall() == 0);
        }

        // 4. Negative cases: missing required import (ReadFile), duplicate import, missing OFT, delay-load.
        {
            SyntheticPe missing;
            missing.PopulateKernelImports({ "CreateFileW", "CreateFileA", "CloseHandle", "ReadFileEx", "SetFilePointerEx" });
            EXPECT(!ara::ResolveKernelFileIat(missing.base, true).ok);
        }
        {
            SyntheticPe dup;
            dup.PopulateKernelImports({ "CreateFileW", "CreateFileW", "CreateFileA", "CloseHandle", "ReadFile", "ReadFileEx", "SetFilePointerEx" });
            EXPECT(!ara::ResolveKernelFileIat(dup.base, true).ok);
        }
        {
            SyntheticPe noOft;
            noOft.PopulateKernelImports(kAll6, true, false);
            EXPECT(!ara::ResolveKernelFileIat(noOft.base, true).ok);
        }
        {
            SyntheticPe delay;
            delay.PopulateKernelImports(kAll6, false, true);
            EXPECT(!ara::ResolveKernelFileIat(delay.base, true).ok);
        }
    }

    void TestPlayerLocatorSynthetic()
    {
        SyntheticPe pe;
        const std::uintptr_t sGame = 0x3800;
        const std::uintptr_t sGetPlayer = 0x3810;
        const std::uintptr_t sObjRef = 0x3820;
        const std::uintptr_t sGetPosX = 0x3840;
        const std::uintptr_t sGetPosY = 0x3860;
        std::memcpy(pe.base + sGame, "Game", 5);
        std::memcpy(pe.base + sGetPlayer, "GetPlayer", 10);
        std::memcpy(pe.base + sObjRef, "ObjectReference", 16);
        std::memcpy(pe.base + sGetPosX, "GetPositionX", 13);
        std::memcpy(pe.base + sGetPosY, "GetPositionY", 13);

        const std::uintptr_t kSingletonRva = 0x5100;

        const std::uintptr_t fnGetPlayer = 0x1100;
        pe.base[fnGetPlayer + 0] = 0x48;
        pe.base[fnGetPlayer + 1] = 0x8B;
        pe.base[fnGetPlayer + 2] = 0x05;
        const std::int32_t playerDisp = static_cast<std::int32_t>(kSingletonRva - (fnGetPlayer + 7));
        std::memcpy(pe.base + fnGetPlayer + 3, &playerDisp, sizeof(playerDisp));
        pe.base[fnGetPlayer + 7] = 0xC3;

        const std::uintptr_t fnPosX = 0x1120;
        const std::uint8_t kPosXBytes[] = { 0xF3, 0x41, 0x0F, 0x10, 0x40, 0x54, 0xC3 };
        std::memcpy(pe.base + fnPosX, kPosXBytes, sizeof(kPosXBytes));

        const std::uintptr_t fnPosY = 0x1140;
        const std::uint8_t kPosYBytes[] = { 0xF3, 0x41, 0x0F, 0x10, 0x40, 0x58, 0xC3 };
        std::memcpy(pe.base + fnPosY, kPosYBytes, sizeof(kPosYBytes));

        WriteRipLea(pe.base, 0x1400, 0x4C, 0x05, sGame);
        WriteRipLea(pe.base, 0x1407, 0x48, 0x15, sGetPlayer);
        WriteRipLea(pe.base, 0x141A, 0x48, 0x05, fnGetPlayer);

        // Also test reversed order (funcName LEA before className LEA!) for GetPositionX
        WriteRipLea(pe.base, 0x1500, 0x48, 0x15, sGetPosX);
        WriteRipLea(pe.base, 0x1507, 0x4C, 0x05, sObjRef);
        WriteRipLea(pe.base, 0x151A, 0x48, 0x05, fnPosX);

        WriteRipLea(pe.base, 0x1600, 0x4C, 0x05, sObjRef);
        WriteRipLea(pe.base, 0x1607, 0x48, 0x15, sGetPosY);
        WriteRipLea(pe.base, 0x161A, 0x48, 0x05, fnPosY);

        const ara::PlayerLocationInfo info = ara::ResolvePlayerLocation(pe.base);
        EXPECT(info.resolved);
        EXPECT(info.playerSingletonRva == kSingletonRva);
        EXPECT(info.posXOffset == 0x54);
        EXPECT(info.posYOffset == 0x58);

        int gx = 999, gy = 999;
        EXPECT(!ara::TryReadPlayerGrid(info, pe.base, gx, gy));

        alignas(16) std::uint8_t fakePlayer[0x100]{};
        const float px = -12345.0f;
        const float py = 8192.5f;
        std::memcpy(fakePlayer + 0x54, &px, sizeof(px));
        std::memcpy(fakePlayer + 0x58, &py, sizeof(py));
        const std::uint8_t* ptr = fakePlayer;
        std::memcpy(pe.base + kSingletonRva, &ptr, sizeof(ptr));

        EXPECT(ara::TryReadPlayerGrid(info, pe.base, gx, gy));
        EXPECT(gx == -4);
        EXPECT(gy == 2);

        const float nanVal = std::numeric_limits<float>::quiet_NaN();
        std::memcpy(fakePlayer + 0x54, &nanVal, sizeof(nanVal));
        EXPECT(!ara::TryReadPlayerGrid(info, pe.base, gx, gy));

        const float hugeVal = 2.0e7f;
        std::memcpy(fakePlayer + 0x54, &hugeVal, sizeof(hugeVal));
        EXPECT(!ara::TryReadPlayerGrid(info, pe.base, gx, gy));

        const std::uint8_t* badPtr = reinterpret_cast<const std::uint8_t*>(0x100);
        std::memcpy(pe.base + kSingletonRva, &badPtr, sizeof(badPtr));
        EXPECT(!ara::TryReadPlayerGrid(info, pe.base, gx, gy));

        // Ambiguous second .text LEA in registration window -> rejected cleanly
        WriteRipLea(pe.base, 0x1424, 0x48, 0x0D, fnPosX);
        EXPECT(!ara::ResolvePlayerLocation(pe.base).resolved);
    }

    std::vector<std::uint8_t> LoadPeVirtualImage(const std::wstring& path)
    {
        std::ifstream f(std::filesystem::path(path), std::ios::binary | std::ios::ate);
        if (!f) return {};
        const std::streamsize sz = f.tellg();
        if (sz <= 0) return {};
        f.seekg(0, std::ios::beg);
        std::vector<std::uint8_t> raw(static_cast<std::size_t>(sz));
        if (!f.read(reinterpret_cast<char*>(raw.data()), sz)) return {};

        const auto* nt = ara::pe::GetNtHeaders(raw.data());
        if (!nt) return {};
        const std::size_t imgSize = nt->OptionalHeader.SizeOfImage;
        if (raw.size() >= imgSize) {
            return raw;
        }
        std::vector<std::uint8_t> img(imgSize, 0);
        const std::size_t hdrCopy = std::min<std::size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size());
        std::memcpy(img.data(), raw.data(), hdrCopy);
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
            if (sec->SizeOfRawData == 0 || sec->PointerToRawData >= raw.size()) continue;
            const std::size_t copyLen = std::min<std::size_t>(sec->SizeOfRawData, raw.size() - sec->PointerToRawData);
            if (sec->VirtualAddress + copyLen <= img.size()) {
                std::memcpy(img.data() + sec->VirtualAddress, raw.data() + sec->PointerToRawData, copyLen);
            }
        }
        return img;
    }

    void TestRealSkyrimBinariesIfPresent()
    {
        struct Target
        {
            const char* label;
            const wchar_t* envVar;
            bool checkPlayerLocator;
            std::uintptr_t expectedPlayerRva;
        };
        const Target targets[] = {
            { "SE 1.5.97 memdump", L"ARA_TEST_MEMDUMP_1597", true, 0x2F26EF8 },
            { "SE 1.5.97 exe", L"ARA_TEST_EXE_1597", false, 0 },
            { "AE 1.6.1170 exe", L"ARA_TEST_EXE_161170", false, 0 },
            { "AE 1.7.104 exe", L"ARA_TEST_EXE_17104", true, 0x3230778 },
        };

        for (const auto& t : targets) {
            wchar_t pathBuf[32768]{};
            const DWORD len = GetEnvironmentVariableW(t.envVar, pathBuf, static_cast<DWORD>(std::size(pathBuf)));
            if (len == 0 || len >= std::size(pathBuf) || !std::filesystem::exists(pathBuf)) {
                continue;
            }
            std::vector<std::uint8_t> img = LoadPeVirtualImage(pathBuf);
            EXPECT(!img.empty());
            if (img.empty()) continue;

            const auto iat = ara::ResolveKernelFileIat(img.data(), false);
            EXPECT(iat.ok);
            if (t.checkPlayerLocator) {
                const auto loc = ara::ResolvePlayerLocation(img.data());
                EXPECT(loc.resolved);
                EXPECT(loc.playerSingletonRva == t.expectedPlayerRva);
                EXPECT(loc.posXOffset == 0x54);
                EXPECT(loc.posYOffset == 0x58);
            }
            std::cout << "test_iat_and_locator: verified real " << t.label << "\n";
        }
    }
}  // namespace

int main()
{
    TestIatHookRestoreAndReinstallChain();
    TestPlayerLocatorSynthetic();
    TestRealSkyrimBinariesIfPresent();

    if (g_failures == 0) {
        std::cout << "test_iat_and_locator: ALL PASSED\n";
        return 0;
    }
    std::cerr << "test_iat_and_locator: " << g_failures << " FAILED\n";
    return 1;
}
