#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "config.h"
#include "list_store.h"
#include "memory_plan.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ara
{
    inline constexpr ULONG kNtFileSequentialOnly = 0x00000004;
    inline constexpr ULONG kNtFileNoIntermediateBuffering = 0x00000008;

    struct FileIdentity
    {
        bool valid = false;
        std::uint64_t volSerial = 0;
        std::uint64_t idLo = 0;
        std::uint64_t idHi = 0;
        std::uint64_t size = 0;
        std::int64_t changeTime = 0;

        bool Matches(const FileIdentity& o) const noexcept
        {
            return valid && o.valid &&
                   volSerial == o.volSerial &&
                   idLo == o.idLo &&
                   idHi == o.idHi &&
                   size == o.size &&
                   changeTime == o.changeTime;
        }
    };

    enum class ReadBufferStatus
    {
        Ok,
        TooLarge,
        Cancelled,
        Failed
    };

    struct IoDispatch
    {
        HANDLE(WINAPI* createFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE) = nullptr;
        HANDLE(WINAPI* createFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE) = nullptr;
        BOOL(WINAPI* closeHandle)(HANDLE) = nullptr;
        BOOL(WINAPI* readFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED) = nullptr;
        BOOL(WINAPI* readFileEx)(HANDLE, LPVOID, DWORD, LPOVERLAPPED, LPOVERLAPPED_COMPLETION_ROUTINE) = nullptr;
        BOOL(WINAPI* setFilePointerEx)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD) = nullptr;
    };

    struct EngineStatsSnapshot
    {
        std::uint64_t gameReads = 0;
        std::uint64_t gameBytes = 0;
        std::uint64_t served = 0;
        std::uint64_t servedBytes = 0;
        std::uint64_t realReads = 0;
        std::uint64_t realBytes = 0;
        std::uint64_t realNs = 0;
        std::uint64_t servedNs = 0;
        std::uint64_t checks = 0;
        std::uint64_t mismatches = 0;
        std::uint64_t identityMismatches = 0;
        std::uint64_t seeks = 0;
        std::uint64_t handedBack = 0;
        std::uint64_t ahead = 0;
        std::uint64_t aheadItems = 0;
        std::uint64_t headItems = 0;
        std::uint64_t headBytes = 0;
        std::uint64_t tailItems = 0;
        std::uint64_t tailBytes = 0;
        std::uint64_t noBufFallback = 0;
        std::uint64_t openFailed = 0;
        std::uint64_t skipped = 0;
        std::uint64_t heldBackMs = 0;
        std::uint64_t dropped = 0;
        std::uint64_t pinned = 0;
        std::uint64_t pinnedPeak = 0;
        std::uint64_t headPinnedPeak = 0;
        std::uint64_t tailPinnedPeak = 0;
        std::uint64_t archiveReads = 0;
        std::uint64_t archiveBytes = 0;
        std::uint64_t archiveNs = 0;
        std::uint64_t otherReads = 0;
        std::uint64_t otherBytes = 0;
        std::uint64_t unlistedReads = 0;
        std::uint64_t unlistedNs = 0;
        std::uint64_t unlistedBytes = 0;
    };

    using NtOpenFn = std::function<HANDLE(const std::wstring& path, ULONG extraOptions)>;
    using PlayerGridFn = std::function<bool(int& outGx, int& outGy)>;
    using MemoryQueryFn = std::function<bool(std::uint64_t& totalPhys, std::uint64_t& availPhys, std::uint64_t& availPageFile)>;

    bool InitNtOpenFunctions() noexcept;
    HANDLE OpenFileQuietlyNt(const std::wstring& path, ULONG extraOptions = 0);
    FileIdentity QueryHandleIdentity(HANDLE h) noexcept;

    // Reads a whole file into a VirtualAlloc buffer (mode 2 = unbuffered DMA with fallback to mode 1 sequential buffered).
    // Returns nullptr on failure, oversize, or cancellation; caller frees with VirtualFree(buf, 0, MEM_RELEASE).
    void* ReadFileIntoVirtualAlloc(
        const std::wstring& path,
        int mode,
        std::uint64_t sectorAlign,
        std::uint64_t maxFileBytes,
        const std::atomic<bool>& keepRunning,
        const NtOpenFn& openFn,
        std::uint64_t& outFileSize,
        FileIdentity& outIdentity,
        bool& outFallbackUsed,
        ReadBufferStatus& outStatus);

    class ReadAheadEngine
    {
    public:
        ReadAheadEngine();
        ~ReadAheadEngine();

        ReadAheadEngine(const ReadAheadEngine&) = delete;
        ReadAheadEngine& operator=(const ReadAheadEngine&) = delete;

        void Configure(
            const Config& cfg,
            const std::wstring& storageDir,
            int defaultThreads,
            std::uint64_t defaultSectorAlign,
            const IoDispatch& io,
            NtOpenFn openFn = {},
            PlayerGridFn playerGridFn = {},
            MemoryQueryFn memoryQueryFn = {},
            std::function<bool()> installHooksFn = {},
            std::function<void()> removeHooksFn = {});

        IoDispatch& MutableIoDispatch() noexcept { return m_io; }
        void SetIoDispatch(const IoDispatch& io) noexcept { m_io = io; }
        void SetPlayerGridFn(PlayerGridFn fn);

        void BeginLoad(const std::wstring& rawSaveName);
        void EndLoad(const char* reason, bool recordList = true);
        void OnSaveGame(const std::wstring& rawSaveName);
        void OnDeleteGame(const std::wstring& rawSaveName);

        // Hook entry points (called from IAT hook trampolines or directly from unit tests).
        HANDLE OnCreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl);
        HANDLE OnCreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl);
        BOOL OnCloseHandle(HANDLE h);
        BOOL OnReadFile(HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPOVERLAPPED ov);
        BOOL OnReadFileEx(HANDLE h, LPVOID buf, DWORD n, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr);
        BOOL OnSetFilePointerEx(HANDLE h, LARGE_INTEGER dist, PLARGE_INTEGER newPos, DWORD method);

        EngineStatsSnapshot SnapshotStats() const noexcept;
        bool IsLoading() const noexcept { return m_loading.load(std::memory_order_acquire); }
        bool IsServing() const noexcept;
        bool IsSessionServeDisabled() const noexcept { return m_sessionDisabled.load(std::memory_order_acquire); }
        MemoryPlan LastPlan() const;
        bool IsFilePrefetchedForTest(const std::wstring& path) const;

    private:
        struct Held
        {
            SRWLOCK lock = SRWLOCK_INIT;
            const std::uint8_t* view = nullptr;
            std::uint64_t size = 0;
            bool isAlloc = false;
            FileIdentity identity{};
        };

        struct Part;

        struct File
        {
            std::wstring path;
            bool archive = false;
            std::size_t workIndex = SIZE_MAX;
            std::uint64_t listSize = 0;
            std::atomic<std::uint64_t> observedSize{ 0 };
            std::atomic<std::uint64_t> gameBytes{ 0 };
            std::atomic<std::uint64_t> order{ 0 };
            std::atomic<bool> gameOpened{ false };
            std::atomic<bool> gameClosed{ false };
            std::atomic<bool> shareEligible{ true };
            std::atomic<int> openHandles{ 0 };
            Held held;

            // Archive-only state
            SRWLOCK partsLock = SRWLOCK_INIT;
            std::vector<std::pair<std::uint64_t, std::uint64_t>> reads;
            std::vector<std::uint64_t> readOrder;
            std::vector<std::shared_ptr<Part>> parts;
            HANDLE section = nullptr;
        };

        struct Part
        {
            std::shared_ptr<File> archive;
            std::size_t workIndex = SIZE_MAX;
            std::uint64_t offset = 0;
            std::uint64_t length = 0;
            std::uint64_t order = 0;
            std::atomic<bool> gameRead{ false };
            Held held;
            std::uint64_t viewOffset = 0;
        };

        struct WorkItem
        {
            std::shared_ptr<File> file;
            std::shared_ptr<Part> part;
            bool head = false;
        };

        struct HandleState
        {
            SRWLOCK ioLock = SRWLOCK_INIT;
            std::shared_ptr<File> file;
            FileIdentity identity{};
            bool handedBack = false;
        };

        struct ArchiveHandleState
        {
            SRWLOCK ioLock = SRWLOCK_INIT;
            std::shared_ptr<File> file;  // null => probed and confirmed not a .bsa archive
        };

        struct ReapItem
        {
            std::shared_ptr<void> owner;
            Held* held = nullptr;
        };

        struct Stats
        {
            std::atomic<std::uint64_t> gameReads{ 0 }, gameBytes{ 0 }, served{ 0 }, servedBytes{ 0 }, realReads{ 0 }, realBytes{ 0 },
                realNs{ 0 }, servedNs{ 0 }, checks{ 0 }, mismatches{ 0 }, identityMismatches{ 0 }, seeks{ 0 }, handedBack{ 0 },
                ahead{ 0 }, aheadItems{ 0 }, headItems{ 0 }, headBytes{ 0 }, tailItems{ 0 }, tailBytes{ 0 }, noBufFallback{ 0 },
                openFailed{ 0 }, skipped{ 0 }, heldBackMs{ 0 }, dropped{ 0 }, pinned{ 0 }, pinnedPeak{ 0 }, headPinnedPeak{ 0 },
                tailPinnedPeak{ 0 }, archiveReads{ 0 }, archiveBytes{ 0 }, archiveNs{ 0 }, otherReads{ 0 }, otherBytes{ 0 },
                unlistedReads{ 0 }, unlistedNs{ 0 }, unlistedBytes{ 0 };
            EngineStatsSnapshot Snapshot() const noexcept;
        };

        // Owned per-load session. Hooks retain a shared_ptr<LoadSession> across their call so EndLoad and a subsequent
        // BeginLoad can NEVER free File, Part, or reap state while a game thread is still unwinding an I/O call.
        struct LoadSession
        {
            SRWLOCK lock = SRWLOCK_INIT;  // Guards files, index, handles, archiveHandles
            std::vector<std::shared_ptr<File>> files;
            std::vector<std::shared_ptr<Part>> parts;
            std::vector<WorkItem> work;
            std::unordered_map<std::wstring, std::shared_ptr<File>> index;
            std::unordered_map<HANDLE, std::shared_ptr<HandleState>> handles;
            std::unordered_map<HANDLE, std::shared_ptr<ArchiveHandleState>> archiveHandles;

            MemoryPlan plan{};
            std::wstring base;
            std::wstring location;

            std::atomic<bool> loading{ false };
            std::atomic<bool> serve{ false };
            std::atomic<std::uint64_t> firstRead{ 0 };
            std::atomic<std::size_t> nextWork{ 0 };
            std::atomic<std::size_t> gameProgressIndex{ 0 };

            // Separate head (private VirtualAlloc) and tail (clean MapViewOfFile) accounting under windowLock.
            SRWLOCK windowLock = SRWLOCK_INIT;
            CONDITION_VARIABLE windowCv = CONDITION_VARIABLE_INIT;
            std::uint64_t headPinned = 0;
            std::uint64_t headReserved = 0;
            std::uint64_t tailPinned = 0;
            std::uint64_t tailReserved = 0;

            SRWLOCK reapLock = SRWLOCK_INIT;
            CONDITION_VARIABLE reapCv = CONDITION_VARIABLE_INIT;
            std::vector<ReapItem> reapQueue;
            bool reaperAccepting = false;
            bool reaperRun = false;

            std::thread reaperThread;
            std::vector<std::thread> workerThreads;
            Stats stats;
        };

        std::uint64_t NowNs() const noexcept;
        std::shared_ptr<LoadSession> AcquireActiveSession() const noexcept;
        std::uint64_t GetVolumeSectorAlignCached(const std::wstring& path);
        DriveKind GetVolumeDriveKindCached(const std::wstring& path);

        void TrackOpen(const std::shared_ptr<LoadSession>& sess, HANDLE h, const wchar_t* name, DWORD access, DWORD share, DWORD disposition, DWORD flags);
        std::shared_ptr<ArchiveHandleState> ResolveArchiveHandle(const std::shared_ptr<LoadSession>& sess, HANDLE h);
        BOOL ReadArchiveHandle(const std::shared_ptr<LoadSession>& sess, const std::shared_ptr<ArchiveHandleState>& ahs, HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPOVERLAPPED ov);

        void ReleaseHeld(const std::shared_ptr<LoadSession>& sess, Held& h);
        void ReleaseLater(const std::shared_ptr<LoadSession>& sess, std::shared_ptr<void> owner, Held* h);
        void DrainReap(const std::shared_ptr<LoadSession>& sess);
        void ReaperLoop(std::shared_ptr<LoadSession> sess);
        void ReleaseAll(const std::shared_ptr<LoadSession>& sess);
        bool DropBehindGame(const std::shared_ptr<LoadSession>& sess, bool isHead);
        void PublishHeld(const std::shared_ptr<LoadSession>& sess, Held& h, void* view, std::uint64_t actualSize, std::uint64_t reservedSize, bool isAlloc, const FileIdentity& identity);
        void* MapAndPrefetch(const std::shared_ptr<LoadSession>& sess, HANDLE section, std::uint64_t offset, std::uint64_t length);
        void WorkerLoop(std::shared_ptr<LoadSession> sess);

        bool LoadWorkFromList(const std::shared_ptr<LoadSession>& sess, const std::wstring& listFileName);
        void PlanHeadTail(const std::shared_ptr<LoadSession>& sess);
        void RecordListForLoad(const std::shared_ptr<LoadSession>& sess);
        void EndLoadLocked(const char* reason, bool recordList);

        Config m_cfg{};
        std::wstring m_storageDir;
        int m_defaultThreads = 4;
        std::uint64_t m_defaultSectorAlign = 4096;
        IoDispatch m_io{};
        NtOpenFn m_openFn;
        SRWLOCK m_gridFnLock = SRWLOCK_INIT;
        PlayerGridFn m_playerGridFn;
        MemoryQueryFn m_memoryQueryFn;
        std::function<bool()> m_installHooksFn;
        std::function<void()> m_removeHooksFn;

        LARGE_INTEGER m_qpf{};

        SRWLOCK m_lifecycleLock = SRWLOCK_INIT;
        mutable SRWLOCK m_sessionLock = SRWLOCK_INIT;
        std::shared_ptr<LoadSession> m_activeSession;
        std::shared_ptr<LoadSession> m_lastSession;  // Retained for post-load stats inspection

        std::vector<IndexRow> m_rows;
        std::unordered_map<std::wstring, std::pair<int, int>> m_saveGrid;

        std::atomic<bool> m_loading{ false };
        std::atomic<bool> m_sessionDisabled{ false };

        SRWLOCK m_volumeCacheLock = SRWLOCK_INIT;
        std::array<std::uint64_t, 26> m_sectorAlignCache{};
        std::array<int, 26> m_driveKindCache{};  // -1 = uncached, else DriveKind
    };
}  // namespace ara
