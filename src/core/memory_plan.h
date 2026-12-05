#pragma once

#include "config.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ara
{
    enum class DriveKind
    {
        Unknown,
        SsdOrNvme,
        Hdd
    };

    struct PlanItemInput
    {
        std::uint64_t size = 0;
        bool isArchivePart = false;
    };

    struct MemoryPlan
    {
        int effectiveHeadMode = 0;
        std::uint64_t effectiveHeadWindow = 0;
        std::uint64_t effectiveTailWindow = 0;
        std::uint64_t keepBytes = 0;
        std::uint64_t splitBytes = 0;
        std::uint64_t headBytes = 0;
        std::uint64_t tailBytes = 0;
        std::size_t headCount = 0;
        std::size_t tailCount = 0;
        std::vector<bool> isHead;
    };

    // Pure planning function for Head/Tail standby preservation and bounded memory caps across 8/16/32/64 GB profiles.
    // When hasPageFileInfo is true, availPageFileBytes == 0 is treated as exhausted commit headroom.
    MemoryPlan ComputeMemoryPlan(
        const Config& cfg,
        std::uint64_t totalPhysBytes,
        std::uint64_t availPhysBytes,
        std::uint64_t availPageFileBytes,
        const std::vector<PlanItemInput>& items,
        bool hasPageFileInfo = true);

    int ChooseWorkerThreads(int configuredThreads, DriveKind drive, unsigned logicalCores) noexcept;

    wchar_t ExtractDriveLetter(const std::wstring& path) noexcept;
    DriveKind DetectDriveKind(const std::wstring& path) noexcept;
    std::uint64_t QueryVolumeSectorAlign(const std::wstring& path) noexcept;
}  // namespace ara
