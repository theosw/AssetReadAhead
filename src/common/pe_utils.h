#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace ara::pe
{
    struct SectionView
    {
        const std::uint8_t* data = nullptr;
        std::uintptr_t rva = 0;
        std::size_t size = 0;
    };

    struct ImportEntry
    {
        std::string dllName;
        std::string funcName;
        void** iatSlot = nullptr;
        std::uintptr_t iatRva = 0;
    };

    struct ImportScanResult
    {
        bool ok = false;
        std::vector<ImportEntry> entries;
        bool hasMissingOftKernel = false;
        bool hasOrdinalKernel = false;
        bool hasDelayLoadKernel = false;
        std::string diagnostic;
    };

    inline std::string ToLowerAscii(std::string s)
    {
        for (char& c : s) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return s;
    }

    inline bool IsKernelFileApiDllName(const std::string& lowerDll)
    {
        return lowerDll == "kernel32.dll" ||
               lowerDll == "kernelbase.dll" ||
               lowerDll.rfind("api-ms-win-core-file-", 0) == 0 ||
               lowerDll.rfind("api-ms-win-core-handle-", 0) == 0;
    }

    inline const IMAGE_NT_HEADERS64* GetNtHeaders(const std::uint8_t* imageBase)
    {
        if (!imageBase) return nullptr;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
        if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000) return nullptr;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(imageBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
        if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return nullptr;
        return nt;
    }

    inline bool RvaRangeInImage(std::size_t imageSize, std::uintptr_t rva, std::size_t len) noexcept
    {
        return rva <= imageSize && len <= (imageSize - rva);
    }

    inline bool ReadBoundedCString(const std::uint8_t* imageBase, std::size_t imageSize, std::uintptr_t rva, std::string& out)
    {
        if (rva == 0 || rva >= imageSize) return false;
        const std::size_t maxLen = std::min<std::size_t>(imageSize - rva, 512);
        const char* p = reinterpret_cast<const char*>(imageBase + rva);
        const void* nul = std::memchr(p, '\0', maxLen);
        if (!nul) return false;
        out.assign(p, static_cast<const char*>(nul) - p);
        return true;
    }

    // Returns the first section matching sectionName (important for SkyrimSE.exe which has two .text sections).
    inline SectionView FindSection(const std::uint8_t* imageBase, const char* sectionName)
    {
        const auto* nt = GetNtHeaders(imageBase);
        if (!nt) return {};
        const std::size_t imageSize = nt->OptionalHeader.SizeOfImage;
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        const std::size_t wantLen = std::strlen(sectionName);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
            char name[9]{};
            std::memcpy(name, sec->Name, 8);
            if (std::strlen(name) == wantLen && std::memcmp(name, sectionName, wantLen) == 0) {
                const std::size_t sz = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
                if (!RvaRangeInImage(imageSize, sec->VirtualAddress, sz)) return {};
                return { imageBase + sec->VirtualAddress, sec->VirtualAddress, sz };
            }
        }
        return {};
    }

    inline ImportScanResult ScanImports(std::uint8_t* imageBase)
    {
        ImportScanResult res;
        const auto* nt = GetNtHeaders(imageBase);
        if (!nt) {
            res.diagnostic = "invalid PE64 headers";
            return res;
        }
        const std::size_t imageSize = nt->OptionalHeader.SizeOfImage;

        const auto& delayDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
        if (delayDir.VirtualAddress && delayDir.Size >= sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) &&
            RvaRangeInImage(imageSize, delayDir.VirtualAddress, delayDir.Size)) {
            const std::size_t maxDesc = delayDir.Size / sizeof(IMAGE_DELAYLOAD_DESCRIPTOR);
            const auto* ddesc = reinterpret_cast<const IMAGE_DELAYLOAD_DESCRIPTOR*>(imageBase + delayDir.VirtualAddress);
            for (std::size_t i = 0; i < maxDesc && ddesc[i].DllNameRVA != 0; ++i) {
                std::string dllName;
                if (ReadBoundedCString(imageBase, imageSize, ddesc[i].DllNameRVA, dllName)) {
                    if (IsKernelFileApiDllName(ToLowerAscii(dllName))) {
                        res.hasDelayLoadKernel = true;
                        res.diagnostic = "delay-loaded kernel file API import: " + dllName;
                    }
                }
            }
        }

        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
            !RvaRangeInImage(imageSize, dir.VirtualAddress, dir.Size)) {
            res.diagnostic = "missing or out-of-bounds import directory";
            return res;
        }

        const std::size_t maxDesc = dir.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(imageBase + dir.VirtualAddress);
        for (std::size_t d = 0; d < maxDesc; ++d) {
            if (desc[d].Name == 0 && desc[d].FirstThunk == 0 && desc[d].OriginalFirstThunk == 0) break;
            if (desc[d].Name == 0 || desc[d].FirstThunk == 0) continue;

            std::string dllName;
            if (!ReadBoundedCString(imageBase, imageSize, desc[d].Name, dllName)) {
                res.diagnostic = "import descriptor DLL name out of bounds";
                return res;
            }
            const std::string lowerDll = ToLowerAscii(dllName);
            const bool isKernel = IsKernelFileApiDllName(lowerDll);

            // Never fall back to FirstThunk for name parsing: at runtime FirstThunk holds resolved addresses, not RVAs.
            if (desc[d].OriginalFirstThunk == 0) {
                if (isKernel) {
                    res.hasMissingOftKernel = true;
                    res.diagnostic = "kernel descriptor lacks OriginalFirstThunk: " + dllName;
                }
                continue;
            }

            const std::uintptr_t iltBaseRva = desc[d].OriginalFirstThunk;
            const std::uintptr_t iatBaseRva = desc[d].FirstThunk;
            for (std::size_t idx = 0;; ++idx) {
                const std::uintptr_t iltEntryRva = iltBaseRva + idx * sizeof(IMAGE_THUNK_DATA64);
                const std::uintptr_t iatEntryRva = iatBaseRva + idx * sizeof(IMAGE_THUNK_DATA64);
                if (!RvaRangeInImage(imageSize, iltEntryRva, sizeof(IMAGE_THUNK_DATA64)) ||
                    !RvaRangeInImage(imageSize, iatEntryRva, sizeof(IMAGE_THUNK_DATA64))) {
                    res.diagnostic = "import thunk table out of bounds for " + dllName;
                    return res;
                }

                const auto* ilt = reinterpret_cast<const IMAGE_THUNK_DATA64*>(imageBase + iltEntryRva);
                auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(imageBase + iatEntryRva);
                if (ilt->u1.AddressOfData == 0) break;

                if (IMAGE_SNAP_BY_ORDINAL64(ilt->u1.Ordinal)) {
                    if (isKernel) {
                        res.hasOrdinalKernel = true;
                        res.diagnostic = "ordinal import in " + dllName;
                    }
                    continue;
                }

                const std::uintptr_t nameStructRva = static_cast<std::uintptr_t>(ilt->u1.AddressOfData);
                if (!RvaRangeInImage(imageSize, nameStructRva, offsetof(IMAGE_IMPORT_BY_NAME, Name) + 1)) {
                    res.diagnostic = "IMAGE_IMPORT_BY_NAME out of bounds for " + dllName;
                    return res;
                }

                std::string funcName;
                if (!ReadBoundedCString(imageBase, imageSize, nameStructRva + offsetof(IMAGE_IMPORT_BY_NAME, Name), funcName)) {
                    res.diagnostic = "import function name unterminated in " + dllName;
                    return res;
                }

                ImportEntry entry;
                entry.dllName = dllName;
                entry.funcName = std::move(funcName);
                entry.iatSlot = reinterpret_cast<void**>(&iat->u1.Function);
                entry.iatRva = iatEntryRva;
                res.entries.push_back(std::move(entry));
            }
        }

        res.ok = true;
        return res;
    }

    inline std::string DescribeAddressModule(const void* addr)
    {
        if (!addr) return "<null>";
        HMODULE mod = nullptr;
        if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                static_cast<LPCWSTR>(addr), &mod) ||
            !mod) {
            return "<unknown module>";
        }
        wchar_t path[MAX_PATH * 4]{};
        const DWORD len = GetModuleFileNameW(mod, path, static_cast<DWORD>(std::size(path) - 1));
        if (len == 0) return "<unknown module>";
        const wchar_t* base = path;
        for (DWORD i = 0; i < len; ++i) {
            if (path[i] == L'\\' || path[i] == L'/') base = path + i + 1;
        }
        char utf8[MAX_PATH * 2]{};
        const int n = WideCharToMultiByte(CP_UTF8, 0, base, -1, utf8, static_cast<int>(std::size(utf8)), nullptr, nullptr);
        return n > 0 ? std::string(utf8) : "<unknown module>";
    }

    inline std::uint64_t Fnv1a64WideLower(const std::wstring& s) noexcept
    {
        std::uint64_t h = 0xCBF29CE484222325ull;
        for (wchar_t c : s) {
            wchar_t lc = (c == L'/') ? L'\\' : c;
            if (lc >= L'A' && lc <= L'Z') lc = static_cast<wchar_t>(lc - L'A' + L'a');
            h ^= static_cast<std::uint16_t>(lc);
            h *= 0x100000001B3ull;
        }
        return h;
    }
}  // namespace ara::pe
