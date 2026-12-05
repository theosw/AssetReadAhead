#include "memory_plan.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <cwctype>

namespace ara
{
    namespace
    {
        constexpr std::uint64_t kMiB = 1ull << 20;
        constexpr std::uint64_t kGiB = 1ull << 30;
        constexpr std::uint64_t kMinWindowBytes = 64ull * kMiB;
        constexpr std::uint64_t kLowAvailThreshold = 7ull * kGiB;
        constexpr std::uint64_t kLowAvailTailCap = 1024ull * kMiB;
        constexpr std::uint64_t kLowTotalRamThreshold = 8ull * kGiB + (256ull * kMiB);  // <= ~8 GiB systems avoid private commit head
        constexpr std::uint64_t kMinHeadAvailPhys = 2560ull * kMiB;                     // 2.5 GiB free physical RAM minimum
        constexpr std::uint64_t kMinHeadAvailCommit = 1024ull * kMiB;                   // 1.0 GiB free commit minimum
        constexpr std::uint64_t kGameLoadHeadroom = 2048ull * kMiB;                     // Keep at least 2 GiB free for Skyrim's allocations
        constexpr std::uint64_t kMinUsefulHeadWindow = 128ull * kMiB;

        bool IsPowerOfTwo(std::uint64_t v) noexcept
        {
            return v != 0 && (v & (v - 1)) == 0;
        }
    }  // namespace

    MemoryPlan ComputeMemoryPlan(
        const Config& cfg,
        std::uint64_t totalPhysBytes,
        std::uint64_t availPhysBytes,
        std::uint64_t availPageFileBytes,
        const std::vector<PlanItemInput>& items,
        bool hasPageFileInfo)
    {
        MemoryPlan plan{};
        plan.isHead.assign(items.size(), false);

        // 1. Bound tail mapped-view working-set window (clean file-backed pages, reclaimable without pagefile).
        if (availPhysBytes == 0) {
            plan.effectiveTailWindow = std::min<std::uint64_t>(cfg.windowBytes, kLowAvailTailCap);
        } else if (availPhysBytes >= kLowAvailThreshold) {
            plan.effectiveTailWindow = std::max<std::uint64_t>(cfg.windowBytes, kMinWindowBytes);
        } else {
            const std::uint64_t scaled = std::clamp(availPhysBytes / 4, kMinWindowBytes, kLowAvailTailCap);
            plan.effectiveTailWindow = std::max<std::uint64_t>(kMinWindowBytes, std::min(cfg.windowBytes, scaled));
        }

        // 2. Bound head VirtualAlloc private commit cap so 8 GB / 16 GB / low-commit systems never OOM or page-thrash.
        const bool totalRamAllowsHead = (totalPhysBytes == 0) || (totalPhysBytes > kLowTotalRamThreshold);
        const bool commitAllowsHead = !hasPageFileInfo || (availPageFileBytes >= kMinHeadAvailCommit);

        if (cfg.headMode > 0 && totalRamAllowsHead && availPhysBytes >= kMinHeadAvailPhys && commitAllowsHead) {
            std::uint64_t cap = std::min(cfg.headWindowBytes, availPhysBytes / 5);
            if (availPhysBytes > kGameLoadHeadroom) {
                cap = std::min(cap, availPhysBytes - kGameLoadHeadroom);
            } else {
                cap = 0;
            }
            if (hasPageFileInfo) {
                cap = std::min(cap, availPageFileBytes / 4);
            }
            if (cap >= kMinUsefulHeadWindow) {
                plan.effectiveHeadMode = cfg.headMode;
                plan.effectiveHeadWindow = cap;
            } else {
                plan.effectiveHeadMode = 0;
                plan.effectiveHeadWindow = 0;
            }
        } else {
            plan.effectiveHeadMode = 0;
            plan.effectiveHeadWindow = 0;
        }

        if (items.empty()) {
            return plan;
        }

        std::uint64_t totalBytes = 0;
        for (const PlanItemInput& it : items) {
            if (it.size <= UINT64_MAX - totalBytes) totalBytes += it.size;
            else totalBytes = UINT64_MAX;
        }

        if (plan.effectiveHeadMode > 0) {
            if (cfg.keepTailOverrideBytes > 0) {
                plan.keepBytes = cfg.keepTailOverrideBytes;
            } else if (availPhysBytes > cfg.keepReserveBytes) {
                plan.keepBytes = availPhysBytes - cfg.keepReserveBytes;
            } else {
                plan.keepBytes = 0;
            }
            plan.splitBytes = (totalBytes > plan.keepBytes) ? (totalBytes - plan.keepBytes) : 0;
        } else {
            plan.keepBytes = totalBytes;
            plan.splitBytes = 0;
        }

        std::uint64_t cum = 0;
        for (std::size_t i = 0; i < items.size(); ++i) {
            const std::uint64_t sz = items[i].size;
            const bool fitsHeadCap = (sz <= plan.effectiveHeadWindow);
            if (!items[i].isArchivePart && plan.effectiveHeadMode > 0 && cum < plan.splitBytes && fitsHeadCap) {
                plan.isHead[i] = true;
                plan.headBytes += sz;
                ++plan.headCount;
            } else {
                plan.isHead[i] = false;
                plan.tailBytes += sz;
                ++plan.tailCount;
            }
            if (sz <= UINT64_MAX - cum) cum += sz;
            else cum = UINT64_MAX;
        }

        return plan;
    }

    int ChooseWorkerThreads(int configuredThreads, DriveKind drive, unsigned logicalCores) noexcept
    {
        if (configuredThreads > 0) {
            return std::clamp(configuredThreads, 1, 16);
        }
        if (drive == DriveKind::Hdd) {
            return 1;
        }
        if (logicalCores <= 2) {
            return 1;
        }
        return std::clamp(static_cast<int>(logicalCores / 2), 2, 4);
    }

    wchar_t ExtractDriveLetter(const std::wstring& path) noexcept
    {
        if (path.size() >= 2 && path[1] == L':' && std::iswalpha(path[0])) {
            return static_cast<wchar_t>(std::towupper(path[0]));
        }
        if (path.size() >= 6 && path.rfind(L"\\\\?\\", 0) == 0 && path[5] == L':' && std::iswalpha(path[4])) {
            return static_cast<wchar_t>(std::towupper(path[4]));
        }
        return 0;
    }

    DriveKind DetectDriveKind(const std::wstring& path) noexcept
    {
        const wchar_t driveLetter = ExtractDriveLetter(path);
        if (!driveLetter) return DriveKind::Unknown;

        wchar_t volPath[16]{};
        volPath[0] = L'\\';
        volPath[1] = L'\\';
        volPath[2] = L'.';
        volPath[3] = L'\\';
        volPath[4] = driveLetter;
        volPath[5] = L':';
        volPath[6] = L'\0';

        // Opening with desiredAccess = 0 queries storage properties without admin privileges.
        HANDLE h = CreateFileW(volPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return DriveKind::Unknown;
        }

        STORAGE_PROPERTY_QUERY query{};
        query.PropertyId = StorageDeviceSeekPenaltyProperty;
        query.QueryType = PropertyStandardQuery;
        DEVICE_SEEK_PENALTY_DESCRIPTOR desc{};
        DWORD returned = 0;
        const BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), &desc, sizeof(desc), &returned, nullptr);
        CloseHandle(h);

        if (!ok || returned < sizeof(desc)) {
            return DriveKind::Unknown;
        }
        return desc.IncursSeekPenalty ? DriveKind::Hdd : DriveKind::SsdOrNvme;
    }

    std::uint64_t QueryVolumeSectorAlign(const std::wstring& path) noexcept
    {
        const wchar_t driveLetter = ExtractDriveLetter(path);
        if (!driveLetter) return 4096ull;

        wchar_t root[8]{ driveLetter, L':', L'\\', L'\0' };
        DWORD sectorsPerCluster = 0;
        DWORD bytesPerSector = 0;
        DWORD freeClusters = 0;
        DWORD totalClusters = 0;
        if (!GetDiskFreeSpaceW(root, &sectorsPerCluster, &bytesPerSector, &freeClusters, &totalClusters)) {
            return 4096ull;
        }
        if (bytesPerSector == 0 || !IsPowerOfTwo(bytesPerSector)) {
            return 4096ull;
        }
        return std::clamp<std::uint64_t>(bytesPerSector, 4096ull, 65536ull);
    }
}  // namespace ara
