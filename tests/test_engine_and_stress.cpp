#include "core/read_ahead_engine.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <thread>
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

    std::vector<std::uint8_t> MakePatternBytes(std::size_t size, std::uint32_t seed)
    {
        std::vector<std::uint8_t> data(size);
        std::uint32_t x = seed ^ 0x9E3779B9u;
        for (std::size_t i = 0; i < size; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data[i] = static_cast<std::uint8_t>(x & 0xFFu);
        }
        return data;
    }

    void WriteFileBytes(const std::filesystem::path& path, const std::vector<std::uint8_t>& data)
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }

    ara::IoDispatch RealWin32Io()
    {
        ara::IoDispatch io{};
        io.createFileW = &::CreateFileW;
        io.createFileA = &::CreateFileA;
        io.closeHandle = &::CloseHandle;
        io.readFile = &::ReadFile;
        io.readFileEx = &::ReadFileEx;
        io.setFilePointerEx = &::SetFilePointerEx;
        return io;
    }

    bool ReadWholeViaEngine(ara::ReadAheadEngine& engine, HANDLE h, std::size_t expectedSize, std::vector<std::uint8_t>& outBuf)
    {
        outBuf.resize(expectedSize);
        std::size_t off = 0;
        while (off < expectedSize) {
            DWORD got = 0;
            const DWORD want = static_cast<DWORD>(std::min<std::size_t>(131072, expectedSize - off));
            if (!engine.OnReadFile(h, outBuf.data() + off, want, &got, nullptr) || got == 0) {
                return false;
            }
            off += got;
        }
        return true;
    }

    void TestNoBufferingAlignmentFallbackAndTooLarge(const std::filesystem::path& dir)
    {
        EXPECT(ara::InitNtOpenFunctions());
        const std::size_t sizes[] = { 17, 4095, 4096, 4097, (5u << 20) + 1234 };
        std::atomic<bool> running{ true };

        for (std::size_t idx = 0; idx < std::size(sizes); ++idx) {
            const auto path = dir / (L"nobuf_" + std::to_wstring(idx) + L".dds");
            const auto expected = MakePatternBytes(sizes[idx], static_cast<std::uint32_t>(100 + idx));
            WriteFileBytes(path, expected);

            std::uint64_t outSize = 0;
            ara::FileIdentity id{};
            bool fallbackUsed = false;
            ara::ReadBufferStatus st = ara::ReadBufferStatus::Failed;
            void* buf = ara::ReadFileIntoVirtualAlloc(
                path.wstring(), 2, 4096, 64ull << 20, running, ara::OpenFileQuietlyNt, outSize, id, fallbackUsed, st);
            EXPECT(buf != nullptr);
            EXPECT(st == ara::ReadBufferStatus::Ok);
            EXPECT(id.valid && id.size == expected.size());
            if (buf) {
                EXPECT(outSize == expected.size());
                EXPECT(!fallbackUsed);
                EXPECT(std::memcmp(buf, expected.data(), expected.size()) == 0);
                VirtualFree(buf, 0, MEM_RELEASE);
            }
        }

        // Oversized file returns TooLarge WITHOUT counting as noBufFallback!
        {
            std::uint64_t outSize = 0;
            ara::FileIdentity id{};
            bool fallbackUsed = false;
            ara::ReadBufferStatus st = ara::ReadBufferStatus::Failed;
            void* buf = ara::ReadFileIntoVirtualAlloc(
                (dir / L"nobuf_4.dds").wstring(), 2, 4096, 1ull << 20, running, ara::OpenFileQuietlyNt, outSize, id, fallbackUsed, st);
            EXPECT(buf == nullptr);
            EXPECT(st == ara::ReadBufferStatus::TooLarge);
            EXPECT(!fallbackUsed);
        }

        // Forced unbuffered open failure -> automatic fallback to buffered sequential (mode 1)
        {
            const auto path = dir / L"nobuf_fallback.dds";
            const auto expected = MakePatternBytes(65537, 777);
            WriteFileBytes(path, expected);

            ara::NtOpenFn failNoBufOpen = [](const std::wstring& p, ULONG extraOpts) -> HANDLE {
                if (extraOpts & ara::kNtFileNoIntermediateBuffering) return INVALID_HANDLE_VALUE;
                return ara::OpenFileQuietlyNt(p, extraOpts);
            };
            std::uint64_t outSize = 0;
            ara::FileIdentity id{};
            bool fallbackUsed = false;
            ara::ReadBufferStatus st = ara::ReadBufferStatus::Failed;
            void* buf = ara::ReadFileIntoVirtualAlloc(
                path.wstring(), 2, 4096, 64ull << 20, running, failNoBufOpen, outSize, id, fallbackUsed, st);
            EXPECT(buf != nullptr);
            EXPECT(st == ara::ReadBufferStatus::Ok);
            if (buf) {
                EXPECT(fallbackUsed);
                EXPECT(outSize == expected.size());
                EXPECT(std::memcmp(buf, expected.data(), expected.size()) == 0);
                VirtualFree(buf, 0, MEM_RELEASE);
            }
        }
    }

    void TestRecordServeParityCoherenceIdentityAndMismatch(const std::filesystem::path& root)
    {
        const auto assetsDir = root / L"assets";
        const auto storeDir = root / L"store";
        std::filesystem::create_directories(assetsDir);
        std::filesystem::create_directories(storeDir);

        std::vector<std::filesystem::path> ddsPaths;
        std::vector<std::vector<std::uint8_t>> ddsData;
        for (int i = 0; i < 8; ++i) {
            auto p = assetsDir / (L"tex_" + std::to_wstring(i) + L".dds");
            auto bytes = MakePatternBytes(1u << 20, static_cast<std::uint32_t>(1000 + i));
            WriteFileBytes(p, bytes);
            ddsPaths.push_back(std::move(p));
            ddsData.push_back(std::move(bytes));
        }
        const auto espPath = assetsDir / L"Plugin.esp";
        WriteFileBytes(espPath, MakePatternBytes(65536, 42));
        const auto partialPath = assetsDir / L"partial.nif";
        WriteFileBytes(partialPath, MakePatternBytes(100000, 43));
        const auto bsaPath = assetsDir / L"TestArchive.bsa";
        const auto bsaBytes = MakePatternBytes(512u << 10, 44);
        WriteFileBytes(bsaPath, bsaBytes);

        HANDLE hBsa = CreateFileW(bsaPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        EXPECT(hBsa != INVALID_HANDLE_VALUE);

        ara::Config cfg{};
        cfg.headMode = 2;
        cfg.compareFirst = 32;
        cfg.sampleEvery = 4;
        cfg.keepTailOverrideBytes = 4ull << 20;

        auto mem32Gb = [](std::uint64_t& total, std::uint64_t& avail, std::uint64_t& page) {
            total = 32ull << 30;
            avail = 12ull << 30;
            page = 16ull << 30;
            return true;
        };
        auto fakeGrid = [](int& gx, int& gy) {
            gx = -16;
            gy = 25;
            return true;
        };

        ara::ReadAheadEngine engine;
        engine.Configure(cfg, storeDir.wstring(), 4, 4096, RealWin32Io(), ara::OpenFileQuietlyNt, fakeGrid, mem32Gb);

        const std::wstring saveName = L"Save5_1CB11F54_0_5374657665_SolitudeWorld_000012_20261205120000_1_1.ess";

        // ---- Load 1: cold recording ----
        engine.BeginLoad(saveName);
        for (int i = 0; i < 8; ++i) {
            HANDLE h = engine.OnCreateFileW(ddsPaths[i].c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            EXPECT(h != INVALID_HANDLE_VALUE);
            std::vector<std::uint8_t> gotBuf;
            EXPECT(ReadWholeViaEngine(engine, h, ddsData[i].size(), gotBuf));
            EXPECT(gotBuf == ddsData[i]);
            EXPECT(engine.OnCloseHandle(h) != 0);
        }
        {
            HANDLE h = engine.OnCreateFileW(espPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            std::uint8_t tmp[4096];
            DWORD got = 0;
            EXPECT(engine.OnReadFile(h, tmp, sizeof(tmp), &got, nullptr) != 0);
            EXPECT(engine.OnCloseHandle(h) != 0);
        }
        {
            HANDLE h = engine.OnCreateFileW(partialPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            std::uint8_t tmp[4096];
            DWORD got = 0;
            EXPECT(engine.OnReadFile(h, tmp, sizeof(tmp), &got, nullptr) != 0);
            EXPECT(engine.OnCloseHandle(h) != 0);
        }
        {
            LARGE_INTEGER pos{};
            pos.QuadPart = 8192;
            EXPECT(SetFilePointerEx(hBsa, pos, nullptr, FILE_BEGIN) != 0);
            std::vector<std::uint8_t> b(32768);
            DWORD got = 0;
            EXPECT(engine.OnReadFile(hBsa, b.data(), static_cast<DWORD>(b.size()), &got, nullptr) != 0);
            EXPECT(got == b.size());
            EXPECT(std::memcmp(b.data(), bsaBytes.data() + 8192, b.size()) == 0);
        }
        engine.EndLoad("kPostLoadGame", true);

        std::vector<ara::IndexRow> rows;
        EXPECT(ara::LoadIndexFile(storeDir.wstring(), rows));
        EXPECT(rows.size() == 1);
        if (!rows.empty()) {
            EXPECT(rows[0].count == 9);
        }

        // ---- Failed load (recordList = false) MUST NOT overwrite the good list! ----
        engine.BeginLoad(saveName);
        engine.EndLoad("kPostLoadGame(failed)", false);
        rows.clear();
        EXPECT(ara::LoadIndexFile(storeDir.wstring(), rows));
        EXPECT(rows.size() == 1 && rows[0].count == 9);

        // ---- Load 2: warm read-ahead + memory serve + SetFilePointer (non-Ex) & DuplicateHandle coherence ----
        engine.BeginLoad(saveName);
        for (int wait = 0; wait < 200; ++wait) {
            if (engine.SnapshotStats().aheadItems >= 9 && engine.IsFilePrefetchedForTest(ddsPaths[0].wstring())) break;
            Sleep(10);
        }
        const auto preStats = engine.SnapshotStats();
        EXPECT(preStats.aheadItems == 9);
        EXPECT(preStats.headItems > 0);
        EXPECT(preStats.tailItems > 0);

        // Test live kernel pointer coherence with non-hooked SetFilePointer + DuplicateHandle (H3 fix!)
        {
            HANDLE h = engine.OnCreateFileW(ddsPaths[0].c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            EXPECT(h != INVALID_HANDLE_VALUE);
            HANDLE hDup = INVALID_HANDLE_VALUE;
            EXPECT(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &hDup, 0, FALSE, DUPLICATE_SAME_ACCESS) != 0);

            std::vector<std::uint8_t> buf(4096);
            DWORD got = 0;
            // Served read via engine advances the TRUE kernel pointer to 4096
            EXPECT(engine.OnReadFile(h, buf.data(), 4096, &got, nullptr) != 0);
            EXPECT(got == 4096);
            EXPECT(std::memcmp(buf.data(), ddsData[0].data(), 4096) == 0);

            // Non-hooked SetFilePointer (32-bit) MUST see offset 4096 immediately!
            const DWORD posNonEx = SetFilePointer(hDup, 0, nullptr, FILE_CURRENT);
            EXPECT(posNonEx == 4096);

            // Seek via non-hooked SetFilePointer on hDup to 8192 -> next OnReadFile on h MUST read from 8192!
            EXPECT(SetFilePointer(hDup, 8192, nullptr, FILE_BEGIN) == 8192);
            EXPECT(engine.OnReadFile(h, buf.data(), 4096, &got, nullptr) != 0);
            EXPECT(got == 4096);
            EXPECT(std::memcmp(buf.data(), ddsData[0].data() + 8192, 4096) == 0);

            // Read the rest from offset 0 so file 0 stays recorded
            EXPECT(SetFilePointer(h, 0, nullptr, FILE_BEGIN) == 0);
            std::vector<std::uint8_t> full;
            EXPECT(ReadWholeViaEngine(engine, h, ddsData[0].size(), full));
            EXPECT(full == ddsData[0]);

            ::CloseHandle(hDup);
            EXPECT(engine.OnCloseHandle(h) != 0);
        }

        // Read files 1..6 whole with seeks
        for (int i = 1; i < 7; ++i) {
            HANDLE h = engine.OnCreateFileW(ddsPaths[i].c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            EXPECT(h != INVALID_HANDLE_VALUE);
            std::vector<std::uint8_t> full;
            EXPECT(ReadWholeViaEngine(engine, h, ddsData[i].size(), full));
            EXPECT(full == ddsData[i]);
            EXPECT(engine.OnCloseHandle(h) != 0);
        }

        // Surviving handle left open across EndLoad
        HANDLE hSurviving = engine.OnCreateFileW(ddsPaths[7].c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        EXPECT(hSurviving != INVALID_HANDLE_VALUE);
        {
            std::vector<std::uint8_t> part(12345);
            DWORD got = 0;
            EXPECT(engine.OnReadFile(hSurviving, part.data(), 12345, &got, nullptr) != 0);
            EXPECT(got == 12345);
            EXPECT(std::memcmp(part.data(), ddsData[7].data(), 12345) == 0);
        }
        engine.EndLoad("kPostLoadGame", true);

        const auto load2Stats = engine.SnapshotStats();
        EXPECT(load2Stats.served > 0);
        EXPECT(load2Stats.checks > 0);
        EXPECT(load2Stats.mismatches == 0);
        EXPECT(load2Stats.pinned == 0);

        {
            LARGE_INTEGER zero{}, actualPos{};
            EXPECT(SetFilePointerEx(hSurviving, zero, &actualPos, FILE_CURRENT) != 0);
            EXPECT(actualPos.QuadPart == 12345);
            ::CloseHandle(hSurviving);
        }

        // ---- Load 3: FileIdentity mismatch (redirected CreateFileW) caught EVEN WITH CompareFirst=0, SampleEvery=0! ----
        {
            const auto redirectTarget = assetsDir / L"redirected_other.dds";
            const auto otherBytes = MakePatternBytes(1u << 20, 9999);
            WriteFileBytes(redirectTarget, otherBytes);

            ara::Config noSampleCfg = cfg;
            noSampleCfg.compareFirst = 0;
            noSampleCfg.sampleEvery = 0;

            ara::IoDispatch redirectIo = RealWin32Io();
            // Redirect CreateFileW for ddsPaths[0] -> redirectTarget (simulates a CreateFileW hook redirecting the game!)
            static std::wstring s_srcPath;
            static std::wstring s_dstPath;
            s_srcPath = ddsPaths[0].wstring();
            s_dstPath = redirectTarget.wstring();
            redirectIo.createFileW = [](LPCWSTR name, DWORD a, DWORD s, LPSECURITY_ATTRIBUTES sa, DWORD d, DWORD f, HANDLE t) -> HANDLE {
                if (name && _wcsicmp(name, s_srcPath.c_str()) == 0) {
                    return ::CreateFileW(s_dstPath.c_str(), a, s, sa, d, f, t);
                }
                return ::CreateFileW(name, a, s, sa, d, f, t);
            };

            ara::ReadAheadEngine idEngine;
            idEngine.Configure(noSampleCfg, storeDir.wstring(), 4, 4096, redirectIo, ara::OpenFileQuietlyNt, fakeGrid, mem32Gb);
            idEngine.BeginLoad(saveName);
            for (int wait = 0; wait < 200; ++wait) {
                if (idEngine.IsFilePrefetchedForTest(ddsPaths[0].wstring())) break;
                Sleep(10);
            }
            EXPECT(idEngine.IsFilePrefetchedForTest(ddsPaths[0].wstring()));

            HANDLE h = idEngine.OnCreateFileW(ddsPaths[0].c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            EXPECT(h != INVALID_HANDLE_VALUE);
            std::vector<std::uint8_t> got(4096);
            DWORD nGot = 0;
            EXPECT(idEngine.OnReadFile(h, got.data(), 4096, &nGot, nullptr) != 0);
            EXPECT(nGot == 4096);
            // MUST return redirected file's bytes, NOT prefetched ddsPaths[0] bytes!
            EXPECT(std::memcmp(got.data(), otherBytes.data(), 4096) == 0);
            EXPECT(idEngine.SnapshotStats().identityMismatches >= 1);
            EXPECT(idEngine.OnCloseHandle(h) != 0);
            idEngine.EndLoad("kPostLoadGame", false);
        }

        // ---- Load 4: Mid-open in-place file mutation triggers sampled MISMATCH auto-disable & returns Windows data ----
        engine.BeginLoad(saveName);
        for (int wait = 0; wait < 200; ++wait) {
            if (engine.IsFilePrefetchedForTest(ddsPaths[0].wstring())) break;
            Sleep(10);
        }
        EXPECT(engine.IsFilePrefetchedForTest(ddsPaths[0].wstring()));
        EXPECT(engine.IsServing());

        // Open ddsPaths[0] BEFORE mutating so FileIdentity matches at open time
        HANDLE hOpen = engine.OnCreateFileW(
            ddsPaths[0].c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        EXPECT(hOpen != INVALID_HANDLE_VALUE);

        // Mutate the file in-place while hOpen is already open!
        std::vector<std::uint8_t> mutated = ddsData[0];
        for (std::size_t i = 0; i < 4096; ++i) mutated[i] ^= 0xFFu;
        {
            HANDLE hMut = CreateFileW(ddsPaths[0].c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            EXPECT(hMut != INVALID_HANDLE_VALUE);
            DWORD written = 0;
            EXPECT(::WriteFile(hMut, mutated.data(), 4096, &written, nullptr) != 0 && written == 4096);
            ::CloseHandle(hMut);
        }

        {
            std::vector<std::uint8_t> readOut(4096);
            DWORD got = 0;
            EXPECT(engine.OnReadFile(hOpen, readOut.data(), 4096, &got, nullptr) != 0);
            EXPECT(got == 4096);
            EXPECT(std::memcmp(readOut.data(), mutated.data(), 4096) == 0);
            EXPECT(engine.SnapshotStats().mismatches == 1);
            EXPECT(!engine.IsServing());
            EXPECT(engine.IsSessionServeDisabled());
            EXPECT(engine.OnCloseHandle(hOpen) != 0);
        }
        engine.EndLoad("kPostLoadGame", false);

        // Next load stays disabled for the rest of the session
        engine.BeginLoad(saveName);
        EXPECT(!engine.IsServing());
        engine.EndLoad("kPostLoadGame", false);

        ::CloseHandle(hBsa);
    }

    // Critical regression test (Astra C1 / Opus H1):
    // Block an in-flight archive ReadFile across EndLoad AND a subsequent BeginLoad -> zero UAF, zero vector race!
    void TestInFlightArchiveReadAcrossEndAndNextBegin(const std::filesystem::path& root)
    {
        const auto assetsDir = root / L"inflight_assets";
        const auto storeDir = root / L"inflight_store";
        std::filesystem::create_directories(assetsDir);
        std::filesystem::create_directories(storeDir);

        const auto bsaPath = assetsDir / L"BlockedArchive.bsa";
        const auto bsaBytes = MakePatternBytes(256u << 10, 12345);
        WriteFileBytes(bsaPath, bsaBytes);

        // Pre-seed index with a BSA part so Load 1 populates File::parts
        EXPECT(ara::WriteListFileAtomic((storeDir / L"a1b2.list").wstring(), {
            L"@0+65536\t" + bsaPath.wstring(),
        }));
        EXPECT(ara::SaveIndexFile(storeDir.wstring(), {
            { L"a1b2.list", L"tamriel", L"BlockSave", 0, 0, true, 65536, 1, 1000 }
        }));

        static HANDLE s_enteredEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        static HANDLE s_releaseEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        static HANDLE s_targetHandle = INVALID_HANDLE_VALUE;
        ResetEvent(s_enteredEvent);
        ResetEvent(s_releaseEvent);

        HANDLE hBsa = CreateFileW(bsaPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        EXPECT(hBsa != INVALID_HANDLE_VALUE);
        s_targetHandle = hBsa;

        ara::IoDispatch io = RealWin32Io();
        io.readFile = [](HANDLE h, LPVOID b, DWORD n, LPDWORD got, LPOVERLAPPED ov) -> BOOL {
            if (h == s_targetHandle) {
                SetEvent(s_enteredEvent);
                WaitForSingleObject(s_releaseEvent, 5000);
            }
            return ::ReadFile(h, b, n, got, ov);
        };

        ara::Config cfg{};
        ara::ReadAheadEngine engine;
        engine.Configure(cfg, storeDir.wstring(), 2, 4096, io, ara::OpenFileQuietlyNt);
        engine.BeginLoad(L"BlockSave.ess");

        // Launch a thread that enters ReadArchiveHandle and blocks inside m_io.readFile
        std::atomic<bool> readOk{ false };
        std::thread archiveReader([&]() {
            std::vector<std::uint8_t> buf(65536);
            DWORD got = 0;
            if (engine.OnReadFile(hBsa, buf.data(), 65536, &got, nullptr) && got == 65536 &&
                std::memcmp(buf.data(), bsaBytes.data(), 65536) == 0) {
                readOk.store(true);
            }
        });

        EXPECT(WaitForSingleObject(s_enteredEvent, 3000) == WAIT_OBJECT_0);

        // Tear down Load 1 AND immediately start Load 2 while archiveReader is STILL blocked inside ReadArchiveHandle!
        engine.EndLoad("kPostLoadGame", true);
        engine.BeginLoad(L"BlockSave.ess");

        // Now release the blocked archive read -> must unwind safely against its owned LoadSession with zero UAF!
        SetEvent(s_releaseEvent);
        archiveReader.join();
        EXPECT(readOk.load());

        engine.EndLoad("kPostLoadGame", false);
        ::CloseHandle(hBsa);
        CloseHandle(s_enteredEvent);
        CloseHandle(s_releaseEvent);
        s_enteredEvent = nullptr;
        s_releaseEvent = nullptr;
        s_targetHandle = INVALID_HANDLE_VALUE;
    }

    void TestConcurrentMultiThreadStressAndStrictWindowCap(const std::filesystem::path& root)
    {
        const auto assetsDir = root / L"stress_assets";
        const auto storeDir = root / L"stress_store";
        std::filesystem::create_directories(assetsDir);
        std::filesystem::create_directories(storeDir);

        constexpr int kFileCount = 24;
        std::vector<std::filesystem::path> paths;
        std::vector<std::vector<std::uint8_t>> payloads;
        std::vector<std::wstring> listLines;
        for (int i = 0; i < kFileCount; ++i) {
            auto p = assetsDir / (L"asset_" + std::to_wstring(i) + L".dds");
            auto bytes = MakePatternBytes(256u << 10, static_cast<std::uint32_t>(5000 + i));
            WriteFileBytes(p, bytes);
            listLines.push_back(std::to_wstring(bytes.size()) + L"\t" + p.wstring());
            paths.push_back(std::move(p));
            payloads.push_back(std::move(bytes));
        }

        EXPECT(ara::WriteListFileAtomic((storeDir / L"deadbeef.list").wstring(), listLines));
        EXPECT(ara::SaveIndexFile(storeDir.wstring(), {
            { L"deadbeef.list", L"tamriel", L"StressSave", 0, 0, true, kFileCount * (256ull << 10), kFileCount, 1000 }
        }));

        ara::Config cfg{};
        cfg.headMode = 2;
        cfg.headWindowBytes = 128ull << 20;
        cfg.windowBytes = 128ull << 20;
        cfg.compareFirst = 16;
        cfg.sampleEvery = 8;
        cfg.keepTailOverrideBytes = 3ull << 20;

        auto mem32Gb = [](std::uint64_t& total, std::uint64_t& avail, std::uint64_t& page) {
            total = 32ull << 30;
            avail = 12ull << 30;
            page = 16ull << 30;
            return true;
        };

        ara::ReadAheadEngine engine;
        engine.Configure(cfg, storeDir.wstring(), 4, 4096, RealWin32Io(), ara::OpenFileQuietlyNt, {}, mem32Gb);
        engine.BeginLoad(L"StressSave.ess");

        std::atomic<int> threadErrors{ 0 };
        std::vector<std::thread> readers;
        for (int t = 0; t < 8; ++t) {
            readers.emplace_back([&, t]() {
                std::mt19937 rng(static_cast<unsigned>(t + 1));
                for (int iter = 0; iter < 12; ++iter) {
                    const int idx = (t * 3 + iter) % kFileCount;
                    HANDLE h = engine.OnCreateFileW(paths[idx].c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (h == INVALID_HANDLE_VALUE) {
                        threadErrors.fetch_add(1);
                        continue;
                    }
                    std::size_t off = 0;
                    const auto& exp = payloads[idx];
                    std::vector<std::uint8_t> chunk(32768);
                    while (off < exp.size()) {
                        const DWORD want = static_cast<DWORD>(std::min<std::size_t>(4096 + (rng() % 16384), exp.size() - off));
                        DWORD got = 0;
                        if (!engine.OnReadFile(h, chunk.data(), want, &got, nullptr) || got != want ||
                            std::memcmp(chunk.data(), exp.data() + off, want) != 0) {
                            threadErrors.fetch_add(1);
                            break;
                        }
                        off += got;
                    }
                    engine.OnCloseHandle(h);
                }
            });
        }

        // 2 threads concurrently reading the SAME shared HANDLE
        HANDLE hShared = engine.OnCreateFileW(paths[0].c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        EXPECT(hShared != INVALID_HANDLE_VALUE);
        std::atomic<std::uint64_t> sharedBytesTotal{ 0 };
        auto sharedReader = [&]() {
            std::vector<std::uint8_t> buf(4096);
            for (;;) {
                DWORD got = 0;
                if (!engine.OnReadFile(hShared, buf.data(), 4096, &got, nullptr)) {
                    threadErrors.fetch_add(1);
                    break;
                }
                if (got == 0) break;
                sharedBytesTotal.fetch_add(got);
            }
        };
        std::thread s1(sharedReader);
        std::thread s2(sharedReader);
        s1.join();
        s2.join();
        EXPECT(sharedBytesTotal.load() == payloads[0].size());
        EXPECT(engine.OnCloseHandle(hShared) != 0);

        for (auto& th : readers) th.join();
        engine.EndLoad("kPostLoadGame", true);

        const auto st = engine.SnapshotStats();
        EXPECT(threadErrors.load() == 0);
        EXPECT(st.mismatches == 0);
        EXPECT(st.pinned == 0);
        EXPECT(st.headPinnedPeak <= engine.LastPlan().effectiveHeadWindow);
        EXPECT(st.tailPinnedPeak <= engine.LastPlan().effectiveTailWindow);
    }
}  // namespace

int main()
{
    const auto tmpRoot = std::filesystem::temp_directory_path() / L"ara_test_engine_stress";
    std::filesystem::remove_all(tmpRoot);
    std::filesystem::create_directories(tmpRoot);

    TestNoBufferingAlignmentFallbackAndTooLarge(tmpRoot);
    TestRecordServeParityCoherenceIdentityAndMismatch(tmpRoot / L"parity");
    TestInFlightArchiveReadAcrossEndAndNextBegin(tmpRoot / L"inflight");
    TestConcurrentMultiThreadStressAndStrictWindowCap(tmpRoot / L"stress");

    std::filesystem::remove_all(tmpRoot);

    if (g_failures == 0) {
        std::cout << "test_engine_and_stress: ALL PASSED\n";
        return 0;
    }
    std::cerr << "test_engine_and_stress: " << g_failures << " FAILED\n";
    return 1;
}
