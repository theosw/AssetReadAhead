#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ara
{
    inline constexpr std::uint64_t kViewGranularity = 0x10000;          // 64 KiB Windows MapViewOfFile offset granularity
    inline constexpr std::uint64_t kDefaultMaxArchivePartBytes = 64ull << 20;  // 64 MiB max single archive view stretch

    struct IndexRow
    {
        std::wstring file;
        std::wstring location;
        std::wstring save;
        int gx = 0;
        int gy = 0;
        bool hasGrid = false;
        std::uint64_t bytes = 0;
        std::uint64_t count = 0;
        long long when = 0;
    };

    struct ListEntry
    {
        bool isArchivePart = false;
        std::wstring path;
        std::uint64_t size = 0;     // loose file size (when !isArchivePart)
        std::uint64_t offset = 0;   // archive part start offset (when isArchivePart)
        std::uint64_t length = 0;   // archive part length (when isArchivePart)
    };

    struct ArchiveReadRange
    {
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        std::uint64_t order = 0;
    };

    struct PickResult
    {
        int index = -1;
        std::wstring reason;
    };

    std::wstring NormalizePathLower(const wchar_t* s);
    bool EndsWithW(const std::wstring& s, const wchar_t* tail);
    bool WantedLoosePath(const wchar_t* path);
    bool IsSafeListFilename(const std::wstring& fileName) noexcept;
    std::wstring ComputeInstallId(const std::wstring& gameDir);

    void ParseSaveName(const std::wstring& raw, std::wstring& outBase, std::wstring& outLocation);

    // Merges raw archive reads into sorted stretches coalescing gaps <= mergeGap bytes (overflow-safe),
    // splitting any resulting stretch exceeding maxPartBytes into bounded chunks.
    std::vector<ArchiveReadRange> CoalesceArchiveReads(
        const std::vector<std::pair<std::uint64_t, std::uint64_t>>& reads,
        const std::vector<std::uint64_t>& orders,
        std::uint64_t mergeGap = kViewGranularity,
        std::uint64_t maxPartBytes = kDefaultMaxArchivePartBytes);

    PickResult PickBestList(
        const std::vector<IndexRow>& rows,
        const std::unordered_map<std::wstring, std::pair<int, int>>& saveGrid,
        const std::wstring& base,
        const std::wstring& location);

    // Removes superseded rows (same save or same location+grid) and enforces maxListsPerLocation.
    // Returns validated safe filenames of removed list files so caller can delete them AFTER index commit.
    std::vector<std::wstring> PruneRowsForInsert(
        std::vector<IndexRow>& rows,
        const IndexRow& incoming,
        int maxListsPerLocation);

    bool LoadIndexFile(const std::wstring& dir, std::vector<IndexRow>& outRows);
    bool SaveIndexFile(const std::wstring& dir, const std::vector<IndexRow>& rows);
    bool LoadSavesFile(const std::wstring& dir, std::unordered_map<std::wstring, std::pair<int, int>>& outSaveGrid);
    bool SaveSavesFile(const std::wstring& dir, const std::unordered_map<std::wstring, std::pair<int, int>>& saveGrid);
    bool ReadListFile(const std::wstring& listPath, bool includeArchives, std::vector<ListEntry>& outEntries);
    bool WriteListFileAtomic(const std::wstring& listPath, const std::vector<std::wstring>& lines);
}  // namespace ara
