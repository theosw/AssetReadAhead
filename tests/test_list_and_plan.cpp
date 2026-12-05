#include "core/config.h"
#include "core/list_store.h"
#include "core/memory_plan.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unordered_map>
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

    constexpr std::uint64_t kMiB = 1ull << 20;
    constexpr std::uint64_t kGiB = 1ull << 30;

    void TestSaveParsingFiltersAndFilenameSafety()
    {
        std::wstring base, loc;
        ara::ParseSaveName(L"C:\\Saves\\Save4_1CB11F54_0_5374657665_SolitudeWorld_000012_20261126110851_1_1.ess", base, loc);
        EXPECT(base == L"Save4_1CB11F54_0_5374657665_SolitudeWorld_000012_20261126110851_1_1");
        EXPECT(loc == L"solitudeworld");

        ara::ParseSaveName(L"Autosave1_ABCD1234_0_4A6F686E_DLC1_Dawnguard_Ext_000405_20261205153000_22_1.ESS", base, loc);
        EXPECT(loc == L"dlc1_dawnguard_ext");

        ara::ParseSaveName(L"my_custom_test.ess", base, loc);
        EXPECT(base == L"my_custom_test");
        EXPECT(loc.empty());

        EXPECT(ara::WantedLoosePath(L"E:\\Nolvus\\Data\\textures\\architecture\\solitude\\sstone01.dds"));
        EXPECT(ara::WantedLoosePath(L"D:\\LoreRim\\Data\\meshes\\actors\\character\\facegendata\\0001.nif"));
        EXPECT(ara::WantedLoosePath(L"Data\\sound\\voice\\skyrim.esm\\male\\line.fuz"));
        EXPECT(!ara::WantedLoosePath(L"Data\\Skyrim.esm"));
        EXPECT(!ara::WantedLoosePath(L"Data\\Mod.esp"));
        EXPECT(!ara::WantedLoosePath(L"Data\\Light.esl"));
        EXPECT(!ara::WantedLoosePath(L"Data\\Skyrim - Textures0.bsa"));
        EXPECT(!ara::WantedLoosePath(L"Data\\SKSE\\Plugins\\AssetReadAhead.dll"));
        EXPECT(!ara::WantedLoosePath(L"Data\\SKSE\\Plugins\\AssetReadAhead.ini"));
        EXPECT(!ara::WantedLoosePath(L"C:\\folder.with.dots\\no_extension"));
        EXPECT(!ara::WantedLoosePath(L""));

        // Safe list filename validation (blocks path traversal / ADS / non-hex names)
        EXPECT(ara::IsSafeListFilename(L"a1b2c3d4.list"));
        EXPECT(ara::IsSafeListFilename(L"0123456789abcdef.list"));
        EXPECT(!ara::IsSafeListFilename(L"..\\..\\evil.list"));
        EXPECT(!ara::IsSafeListFilename(L"sub\\abc.list"));
        EXPECT(!ara::IsSafeListFilename(L"C:\\abc.list"));
        EXPECT(!ara::IsSafeListFilename(L"abc.list:ads"));
        EXPECT(!ara::IsSafeListFilename(L"stress.list"));
        EXPECT(!ara::IsSafeListFilename(L".list"));
        EXPECT(!ara::IsSafeListFilename(L"0123456789abcdef0.list"));  // > 16 hex chars

        const std::wstring id1 = ara::ComputeInstallId(L"E:\\Nolvus\\Instances\\Nolvus Awakening\\STOCK GAME");
        const std::wstring id2 = ara::ComputeInstallId(L"e:/nolvus/instances/nolvus awakening/stock game");
        const std::wstring id3 = ara::ComputeInstallId(L"D:\\LoreRim\\Stock Game");
        EXPECT(id1.size() == 16);
        EXPECT(id1 == id2);
        EXPECT(id1 != id3);
    }

    void TestBsaRangeCoalescingAndSplitting()
    {
        std::vector<std::pair<std::uint64_t, std::uint64_t>> reads = {
            { 200000, 10000 },   // order 5
            { 1000, 4096 },      // order 1
            { 5000, 4096 },      // overlapping, order 4
            { 40000, 8192 },     // gap <= 65536 -> coalesces, order 2
            { 100000, 0 },       // zero length -> ignored
            { 260000, 4096 },    // coalesces with 200000, order 6
            { 400000, 1024 },    // separate stretch, order 7
        };
        std::vector<std::uint64_t> orders = { 5, 1, 4, 2, 3, 6, 7 };

        const auto merged = ara::CoalesceArchiveReads(reads, orders, 65536);
        EXPECT(merged.size() == 3);
        if (merged.size() == 3) {
            EXPECT(merged[0].offset == 1000);
            EXPECT(merged[0].length == (40000 + 8192) - 1000);
            EXPECT(merged[0].order == 1);

            EXPECT(merged[1].offset == 200000);
            EXPECT(merged[1].length == (260000 + 4096) - 200000);
            EXPECT(merged[1].order == 5);

            EXPECT(merged[2].offset == 400000);
            EXPECT(merged[2].length == 1024);
            EXPECT(merged[2].order == 7);
        }

        // Huge contiguous span (> maxPartBytes) MUST split into bounded chunks (H4 fix)
        std::vector<std::pair<std::uint64_t, std::uint64_t>> hugeReads = {
            { 0, 150 * kMiB },
        };
        std::vector<std::uint64_t> hugeOrders = { 1 };
        const auto split = ara::CoalesceArchiveReads(hugeReads, hugeOrders, 65536, 64 * kMiB);
        EXPECT(split.size() == 3);
        if (split.size() == 3) {
            EXPECT(split[0].offset == 0 && split[0].length == 64 * kMiB);
            EXPECT(split[1].offset == 64 * kMiB && split[1].length == 64 * kMiB);
            EXPECT(split[2].offset == 128 * kMiB && split[2].length == 22 * kMiB);
        }

        // Overflow safety near UINT64_MAX
        std::vector<std::pair<std::uint64_t, std::uint64_t>> nearMax = {
            { UINT64_MAX - 1000, 500 },
            { UINT64_MAX - 200, 100 },
        };
        std::vector<std::uint64_t> maxOrders = { 10, 2 };
        const auto mergedMax = ara::CoalesceArchiveReads(nearMax, maxOrders, 65536);
        EXPECT(mergedMax.size() == 1);
        if (mergedMax.size() == 1) {
            EXPECT(mergedMax[0].offset == UINT64_MAX - 1000);
            EXPECT(mergedMax[0].length == 900);
            EXPECT(mergedMax[0].order == 2);
        }
    }

    void TestListMatchingPersistenceAndPathTraversalRejection()
    {
        std::vector<ara::IndexRow> rows = {
            { L"a001.list", L"tamriel", L"Save1", 10, 10, true, 1000, 10, 100 },
            { L"b002.list", L"tamriel", L"Save2", 12, 11, true, 2000, 20, 200 },
            { L"c003.list", L"tamriel", L"Save3", 30, 30, true, 3000, 30, 300 },
            { L"d004.list", L"whiterun", L"Save4", 0, 0, false, 4000, 40, 400 },
        };
        std::unordered_map<std::wstring, std::pair<int, int>> saveGrid = {
            { L"SaveNearB", { 12, 12 } },
            { L"SaveFar", { 50, 50 } },
        };

        EXPECT(ara::PickBestList(rows, saveGrid, L"Save1", L"tamriel").index == 0);
        EXPECT(ara::PickBestList(rows, saveGrid, L"SaveNearB", L"tamriel").index == 1);
        EXPECT(ara::PickBestList(rows, saveGrid, L"SaveFar", L"tamriel").index == -1);
        EXPECT(ara::PickBestList(rows, saveGrid, L"SaveUnknownGrid", L"tamriel").index == 2);

        ara::IndexRow incoming{ L"e005.list", L"tamriel", L"Save5", 12, 11, true, 5000, 50, 500 };
        auto removed = ara::PruneRowsForInsert(rows, incoming, 2);
        EXPECT(removed.size() == 2);
        rows.push_back(incoming);

        const auto tmpDir = std::filesystem::temp_directory_path() / L"ara_test_list_store";
        std::filesystem::remove_all(tmpDir);
        std::filesystem::create_directories(tmpDir);

        EXPECT(ara::SaveIndexFile(tmpDir.wstring(), rows));
        EXPECT(ara::SaveSavesFile(tmpDir.wstring(), saveGrid));
        EXPECT(ara::WriteListFileAtomic((tmpDir / L"e005.list").wstring(), {
            L"4096\tC:\\Assets\\tex1.dds",
            L"@65536+131072\tC:\\Assets\\Archive.bsa",
        }));

        // Inject a malicious path-traversal row into index.tsv and verify LoadIndexFile rejects it!
        {
            std::ofstream app(tmpDir / L"index.tsv", std::ios::app);
            app << "..\\..\\important.txt\ttamriel\t0\t0\t1\tEvilSave\t100\t1\t99999\n";
        }

        std::vector<ara::IndexRow> loadedRows;
        std::unordered_map<std::wstring, std::pair<int, int>> loadedSaves;
        std::vector<ara::ListEntry> loadedEntries;
        EXPECT(ara::LoadIndexFile(tmpDir.wstring(), loadedRows));
        EXPECT(ara::LoadSavesFile(tmpDir.wstring(), loadedSaves));
        EXPECT(ara::ReadListFile((tmpDir / L"e005.list").wstring(), true, loadedEntries));
        EXPECT(loadedRows.size() == rows.size());  // Malicious row rejected!
        EXPECT(loadedSaves.size() == saveGrid.size());
        EXPECT(loadedEntries.size() == 2);
        EXPECT(!loadedEntries[0].isArchivePart && loadedEntries[0].size == 4096);
        EXPECT(loadedEntries[1].isArchivePart && loadedEntries[1].offset == 65536 && loadedEntries[1].length == 131072);

        std::vector<ara::ListEntry> looseOnly;
        EXPECT(ara::ReadListFile((tmpDir / L"e005.list").wstring(), false, looseOnly));
        EXPECT(looseOnly.size() == 1);

        std::filesystem::remove_all(tmpDir);
    }

    void TestMemoryPlanAcrossRamProfiles()
    {
        ara::Config cfg{};

        std::vector<ara::PlanItemInput> items;
        for (int i = 0; i < 260; ++i) items.push_back({ 50 * kMiB, false });
        for (int i = 0; i < 10; ++i) items.push_back({ 50 * kMiB, true });

        // Profile 1: 8 GB RAM (even with 3.5 GiB free!) -> MUST disable private VirtualAlloc head!
        {
            const auto p = ara::ComputeMemoryPlan(cfg, 8 * kGiB, (3 * kGiB) + (512 * kMiB), 6 * kGiB, items, true);
            EXPECT(p.effectiveHeadMode == 0);
            EXPECT(p.effectiveHeadWindow == 0);
            EXPECT(p.headCount == 0);
            EXPECT(p.tailCount == items.size());
            EXPECT(p.effectiveTailWindow <= 1024 * kMiB);
        }

        // Profile 2: 16 GB RAM (avail 5.0 GiB, commit 8.0 GiB) -> bounded head (1024 MiB), bounded tail (1024 MiB)
        {
            const auto p = ara::ComputeMemoryPlan(cfg, 16 * kGiB, 5 * kGiB, 8 * kGiB, items, true);
            EXPECT(p.effectiveHeadMode == 2);
            EXPECT(p.effectiveHeadWindow == 1024 * kMiB);
            EXPECT(p.effectiveTailWindow == 1024 * kMiB);
            EXPECT(p.keepBytes == 512 * kMiB);
            EXPECT(p.headCount > 0 && p.tailCount >= 10);
            for (std::size_t i = 260; i < items.size(); ++i) {
                EXPECT(!p.isHead[i]);
            }
        }

        // Profile 3: 32 GB RAM (avail 10.5 GiB, commit 16 GiB) -> full 1536 MiB head, 2048 MiB tail, ~6.0 GiB Standby tail
        {
            const auto p = ara::ComputeMemoryPlan(cfg, 32 * kGiB, (10 * kGiB) + (512 * kMiB), 16 * kGiB, items, true);
            EXPECT(p.effectiveHeadMode == 2);
            EXPECT(p.effectiveHeadWindow == 1536 * kMiB);
            EXPECT(p.effectiveTailWindow == 2048 * kMiB);
            EXPECT(p.keepBytes == 6 * kGiB);
            EXPECT(p.headBytes > 6 * kGiB && p.headBytes < 8 * kGiB);
            EXPECT(p.tailBytes >= 5 * kGiB);
        }

        // Profile 4: 64 GB RAM (avail 40 GiB, commit 48 GiB) -> entire 13.5 GiB fits in Standby tail (0 head!)
        {
            const auto p = ara::ComputeMemoryPlan(cfg, 64 * kGiB, 40 * kGiB, 48 * kGiB, items, true);
            EXPECT(p.effectiveHeadMode == 2);
            EXPECT(p.splitBytes == 0);
            EXPECT(p.headCount == 0);
            EXPECT(p.tailCount == items.size());
            EXPECT(p.effectiveTailWindow == 2048 * kMiB);
        }

        // Profile 5: Exhausted commit (availPageFile == 0 with hasPageFileInfo == true) -> disables private head!
        {
            const auto p = ara::ComputeMemoryPlan(cfg, 32 * kGiB, 10 * kGiB, 0, items, true);
            EXPECT(p.effectiveHeadMode == 0);
            EXPECT(p.headCount == 0);
        }

        // Profile 6: Single oversized loose file (2 GiB > 1536 MiB head cap) routes to tail
        {
            std::vector<ara::PlanItemInput> bigItems = { { 2 * kGiB, false }, { 50 * kMiB, false } };
            ara::Config cfgSmallTail = cfg;
            cfgSmallTail.keepTailOverrideBytes = 10 * kMiB;
            const auto p = ara::ComputeMemoryPlan(cfgSmallTail, 32 * kGiB, 10 * kGiB, 16 * kGiB, bigItems, true);
            EXPECT(!p.isHead[0]);
            EXPECT(p.isHead[1]);
        }

        EXPECT(ara::ChooseWorkerThreads(0, ara::DriveKind::Hdd, 16) == 1);
        EXPECT(ara::ChooseWorkerThreads(0, ara::DriveKind::SsdOrNvme, 16) == 4);
        EXPECT(ara::ChooseWorkerThreads(0, ara::DriveKind::SsdOrNvme, 4) == 2);
        EXPECT(ara::ChooseWorkerThreads(0, ara::DriveKind::SsdOrNvme, 2) == 1);
        EXPECT(ara::ChooseWorkerThreads(8, ara::DriveKind::Hdd, 16) == 8);
    }
}  // namespace

int main()
{
    TestSaveParsingFiltersAndFilenameSafety();
    TestBsaRangeCoalescingAndSplitting();
    TestListMatchingPersistenceAndPathTraversalRejection();
    TestMemoryPlanAcrossRamProfiles();

    if (g_failures == 0) {
        std::cout << "test_list_and_plan: ALL PASSED\n";
        return 0;
    }
    std::cerr << "test_list_and_plan: " << g_failures << " FAILED\n";
    return 1;
}
