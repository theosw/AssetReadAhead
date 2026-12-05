#pragma once

#include "../common/ini.h"

#include <algorithm>
#include <cstdint>
#include <string>

namespace ara
{
    struct Config
    {
        bool enabled = true;
        bool readAhead = true;
        bool serveFromMemory = true;
        bool archives = true;
        int threads = 0;  // 0 = auto (1 on HDD, clamp(cores/2, 2, 4) on SSD/NVMe); 1..16 = explicit
        std::uint64_t windowBytes = 2048ull << 20;      // Max tail mapped-view window (MiB -> bytes)
        int headMode = 2;                               // 0 = MapViewOfFile all, 1 = sequential VirtualAlloc head, 2 = unbuffered VirtualAlloc head
        std::uint64_t headWindowBytes = 1536ull << 20;  // Max head VirtualAlloc pool (MiB -> bytes)
        std::uint64_t keepReserveBytes = 4608ull << 20; // RAM reserved for OS + game allocations when sizing Priority-5 Standby tail
        std::uint64_t keepTailOverrideBytes = 0;        // 0 = auto from availPhys - keepReserveBytes; >0 = explicit tail MiB
        std::uint64_t minBytes = 0;                     // Minimum loose file size (KiB -> bytes) to record
        int compareFirst = 32;                          // First N memory-served reads verified byte-for-byte against real ReadFile
        int sampleEvery = 256;                          // After compareFirst, verify 1 in N served reads (0 = off)
        int maxListsPerLocation = 8;                    // Max recorded lists retained per location
    };

    inline Config LoadConfigFromIni(const std::wstring& iniPath)
    {
        Config cfg{};
        const auto num = [&](const wchar_t* key, int def) {
            return ini::ReadInt(iniPath, L"General", key, def);
        };

        cfg.enabled = num(L"Enabled", 1) != 0;
        cfg.readAhead = num(L"ReadAhead", 1) != 0;
        cfg.serveFromMemory = num(L"ServeFromMemory", 1) != 0;
        cfg.archives = num(L"Archives", 1) != 0;
        cfg.threads = std::clamp(num(L"Threads", 0), 0, 16);
        cfg.windowBytes = static_cast<std::uint64_t>(std::clamp(num(L"WindowMB", 2048), 64, 16384)) << 20;
        cfg.headMode = std::clamp(num(L"HeadMode", 2), 0, 2);
        cfg.headWindowBytes = static_cast<std::uint64_t>(std::clamp(num(L"HeadWindowMB", 1536), 64, 4096)) << 20;
        cfg.keepReserveBytes = static_cast<std::uint64_t>(std::clamp(num(L"KeepReserveMB", 4608), 0, 32768)) << 20;
        cfg.keepTailOverrideBytes = static_cast<std::uint64_t>(std::clamp(num(L"KeepTailMB", 0), 0, 65536)) << 20;
        cfg.minBytes = static_cast<std::uint64_t>(std::max(num(L"MinKB", 0), 0)) << 10;
        cfg.compareFirst = std::max(num(L"CompareFirst", 32), 0);
        cfg.sampleEvery = std::max(num(L"SampleEvery", 256), 0);
        cfg.maxListsPerLocation = std::clamp(num(L"MaxListsPerLocation", 8), 1, 64);
        return cfg;
    }
}  // namespace ara
