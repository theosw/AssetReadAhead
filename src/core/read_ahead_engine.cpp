#include "read_ahead_engine.h"

#include "../common/logger.h"

#include <winternl.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace ara
{
    namespace
    {
        struct SrwSharedGuard
        {
            SRWLOCK* lock;
            explicit SrwSharedGuard(SRWLOCK& l) noexcept : lock(&l) { AcquireSRWLockShared(lock); }
            ~SrwSharedGuard() { ReleaseSRWLockShared(lock); }
            SrwSharedGuard(const SrwSharedGuard&) = delete;
            SrwSharedGuard& operator=(const SrwSharedGuard&) = delete;
        };

        struct SrwExclusiveGuard
        {
            SRWLOCK* lock;
            explicit SrwExclusiveGuard(SRWLOCK& l) noexcept : lock(&l) { AcquireSRWLockExclusive(lock); }
            ~SrwExclusiveGuard() { ReleaseSRWLockExclusive(lock); }
            SrwExclusiveGuard(const SrwExclusiveGuard&) = delete;
            SrwExclusiveGuard& operator=(const SrwExclusiveGuard&) = delete;
        };

        using NtCreateFile_t = NTSTATUS(NTAPI)(
            PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
            ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
        using RtlDosPathNameToNtPathName_t = BOOLEAN(NTAPI)(PCWSTR, PUNICODE_STRING, PWSTR*, PVOID);
        using RtlFreeUnicodeString_t = VOID(NTAPI)(PUNICODE_STRING);

        NtCreateFile_t* g_ntCreateFile = nullptr;
        RtlDosPathNameToNtPathName_t* g_ntDosToNt = nullptr;
        RtlFreeUnicodeString_t* g_ntFreeString = nullptr;

        constexpr std::uint64_t kTouchChunkBytes = 4ull << 20;  // 4 MiB cancellable touch/prefetch stride
        constexpr DWORD kVerifyChunkBytes = 1u << 20;           // 1 MiB bounded verification scratch cap

        bool SafeCopy(void* dst, const void* src, std::size_t n) noexcept
        {
            __try {
                std::memcpy(dst, src, n);
                return true;
            } __except (GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR || GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
                            ? EXCEPTION_EXECUTE_HANDLER
                            : EXCEPTION_CONTINUE_SEARCH) {
                return false;
            }
        }

        bool SafeTouchChunk(const std::uint8_t* p, std::uint64_t n) noexcept
        {
            __try {
                volatile std::uint8_t sink = 0;
                for (std::uint64_t off = 0; off < n; off += 4096) {
                    sink = static_cast<std::uint8_t>(sink + p[off]);
                }
                return true;
            } __except (GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR || GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
                            ? EXCEPTION_EXECUTE_HANDLER
                            : EXCEPTION_CONTINUE_SEARCH) {
                return false;
            }
        }

        bool DefaultMemoryQuery(std::uint64_t& totalPhys, std::uint64_t& availPhys, std::uint64_t& availPageFile)
        {
            MEMORYSTATUSEX ms{};
            ms.dwLength = sizeof(ms);
            if (!GlobalMemoryStatusEx(&ms)) return false;
            totalPhys = ms.ullTotalPhys;
            availPhys = ms.ullAvailPhys;
            availPageFile = ms.ullAvailPageFile;
            return true;
        }
    }  // namespace

    bool InitNtOpenFunctions() noexcept
    {
        if (g_ntCreateFile && g_ntDosToNt && g_ntFreeString) return true;
        const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return false;
        g_ntCreateFile = reinterpret_cast<NtCreateFile_t*>(GetProcAddress(ntdll, "NtCreateFile"));
        g_ntDosToNt = reinterpret_cast<RtlDosPathNameToNtPathName_t*>(GetProcAddress(ntdll, "RtlDosPathNameToNtPathName_U"));
        g_ntFreeString = reinterpret_cast<RtlFreeUnicodeString_t*>(GetProcAddress(ntdll, "RtlFreeUnicodeString"));
        return g_ntCreateFile && g_ntDosToNt && g_ntFreeString;
    }

    HANDLE OpenFileQuietlyNt(const std::wstring& path, ULONG extraOptions)
    {
        if (!InitNtOpenFunctions()) return INVALID_HANDLE_VALUE;
        UNICODE_STRING name{};
        if (!g_ntDosToNt(path.c_str(), &name, nullptr, nullptr)) return INVALID_HANDLE_VALUE;
        OBJECT_ATTRIBUTES oa{};
        InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        IO_STATUS_BLOCK io{};
        HANDLE h = nullptr;
        const NTSTATUS st = g_ntCreateFile(
            &h,
            FILE_GENERIC_READ,
            &oa,
            &io,
            nullptr,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            1 /* FILE_OPEN */,
            0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */ | 0x40 /* FILE_NON_DIRECTORY_FILE */ | extraOptions,
            nullptr,
            0);
        g_ntFreeString(&name);
        return (st >= 0 && h) ? h : INVALID_HANDLE_VALUE;
    }

    FileIdentity QueryHandleIdentity(HANDLE h) noexcept
    {
        FileIdentity id{};
        if (!h || h == INVALID_HANDLE_VALUE) return id;

        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) return id;
        id.size = static_cast<std::uint64_t>(sz.QuadPart);

        FILE_ID_INFO fid{};
        if (GetFileInformationByHandleEx(h, FileIdInfo, &fid, sizeof(fid))) {
            id.volSerial = fid.VolumeSerialNumber;
            std::memcpy(&id.idLo, fid.FileId.Identifier, 8);
            std::memcpy(&id.idHi, fid.FileId.Identifier + 8, 8);
            id.valid = true;
        } else {
            BY_HANDLE_FILE_INFORMATION bhfi{};
            if (GetFileInformationByHandle(h, &bhfi)) {
                id.volSerial = bhfi.dwVolumeSerialNumber;
                id.idLo = (static_cast<std::uint64_t>(bhfi.nFileIndexHigh) << 32) | bhfi.nFileIndexLow;
                id.idHi = 0;
                id.valid = true;
            }
        }
        if (!id.valid) return id;

        FILE_BASIC_INFO basic{};
        if (GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic))) {
            id.changeTime = basic.ChangeTime.QuadPart ? basic.ChangeTime.QuadPart : basic.LastWriteTime.QuadPart;
        } else {
            FILETIME lastWrite{};
            if (GetFileTime(h, nullptr, nullptr, &lastWrite)) {
                ULARGE_INTEGER u{};
                u.LowPart = lastWrite.dwLowDateTime;
                u.HighPart = lastWrite.dwHighDateTime;
                id.changeTime = static_cast<std::int64_t>(u.QuadPart);
            }
        }
        return id;
    }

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
        ReadBufferStatus& outStatus)
    {
        outFileSize = 0;
        outIdentity = {};
        outFallbackUsed = false;
        outStatus = ReadBufferStatus::Failed;
        if (!openFn || !keepRunning.load(std::memory_order_acquire)) {
            outStatus = ReadBufferStatus::Cancelled;
            return nullptr;
        }

        const std::uint64_t align = (sectorAlign >= 4096 && (sectorAlign & (sectorAlign - 1)) == 0 && sectorAlign <= 65536)
                                        ? sectorAlign
                                        : 4096ull;
        const std::uint64_t alignMask = align - 1;

        auto attempt = [&](bool noBuf, ReadBufferStatus& status) -> void* {
            status = ReadBufferStatus::Failed;
            if (!keepRunning.load(std::memory_order_acquire)) {
                status = ReadBufferStatus::Cancelled;
                return nullptr;
            }
            const ULONG opts = noBuf ? (kNtFileNoIntermediateBuffering | kNtFileSequentialOnly) : kNtFileSequentialOnly;
            HANDLE h = openFn(path, opts);
            if (h == INVALID_HANDLE_VALUE || !h) return nullptr;

            const FileIdentity id = QueryHandleIdentity(h);
            if (!id.valid || id.size == 0) {
                ::CloseHandle(h);
                return nullptr;
            }
            const std::uint64_t fileSize = id.size;
            if (maxFileBytes > 0 && fileSize > maxFileBytes) {
                ::CloseHandle(h);
                status = ReadBufferStatus::TooLarge;
                return nullptr;
            }
            if (fileSize > UINT64_MAX - alignMask) {
                ::CloseHandle(h);
                status = ReadBufferStatus::TooLarge;
                return nullptr;
            }
            const std::uint64_t allocSize = (fileSize + alignMask) & ~alignMask;
            void* buf = VirtualAlloc(nullptr, static_cast<SIZE_T>(allocSize), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!buf) {
                ::CloseHandle(h);
                return nullptr;
            }

            std::uint64_t done = 0;
            bool ok = true;
            constexpr std::uint64_t kChunk = 4ull << 20;  // 4 MiB, multiple of 4096..65536
            while (done < fileSize) {
                if (!keepRunning.load(std::memory_order_acquire)) {
                    status = ReadBufferStatus::Cancelled;
                    ok = false;
                    break;
                }
                const std::uint64_t rem = fileSize - done;
                const std::uint64_t want = std::min(rem, kChunk);
                const std::uint64_t alignedWant = noBuf ? ((want + alignMask) & ~alignMask) : want;
                const DWORD toRead = static_cast<DWORD>(alignedWant);
                DWORD got = 0;
                if (!::ReadFile(h, static_cast<std::uint8_t*>(buf) + done, toRead, &got, nullptr) || got == 0) {
                    ok = false;
                    break;
                }
                const std::uint64_t accepted = std::min<std::uint64_t>(got, rem);
                done += accepted;
                if (noBuf && done < fileSize && (done & alignMask) != 0) {
                    ok = false;
                    break;
                }
            }

            // Re-verify identity after read to reject concurrent in-place modification during read.
            const FileIdentity postId = ok ? QueryHandleIdentity(h) : FileIdentity{};
            ::CloseHandle(h);

            if (!ok || done != fileSize || !id.Matches(postId)) {
                VirtualFree(buf, 0, MEM_RELEASE);
                return nullptr;
            }
            outFileSize = fileSize;
            outIdentity = postId;
            status = ReadBufferStatus::Ok;
            return buf;
        };

        if (mode == 2) {
            ReadBufferStatus st = ReadBufferStatus::Failed;
            if (void* buf = attempt(true, st)) {
                outStatus = ReadBufferStatus::Ok;
                return buf;
            }
            if (st == ReadBufferStatus::Cancelled || st == ReadBufferStatus::TooLarge) {
                outStatus = st;
                return nullptr;
            }
            outFallbackUsed = true;
        }
        return attempt(false, outStatus);
    }

    EngineStatsSnapshot ReadAheadEngine::Stats::Snapshot() const noexcept
    {
        EngineStatsSnapshot s{};
        s.gameReads = gameReads.load(std::memory_order_relaxed);
        s.gameBytes = gameBytes.load(std::memory_order_relaxed);
        s.served = served.load(std::memory_order_relaxed);
        s.servedBytes = servedBytes.load(std::memory_order_relaxed);
        s.realReads = realReads.load(std::memory_order_relaxed);
        s.realBytes = realBytes.load(std::memory_order_relaxed);
        s.realNs = realNs.load(std::memory_order_relaxed);
        s.servedNs = servedNs.load(std::memory_order_relaxed);
        s.checks = checks.load(std::memory_order_relaxed);
        s.mismatches = mismatches.load(std::memory_order_relaxed);
        s.identityMismatches = identityMismatches.load(std::memory_order_relaxed);
        s.seeks = seeks.load(std::memory_order_relaxed);
        s.handedBack = handedBack.load(std::memory_order_relaxed);
        s.ahead = ahead.load(std::memory_order_relaxed);
        s.aheadItems = aheadItems.load(std::memory_order_relaxed);
        s.headItems = headItems.load(std::memory_order_relaxed);
        s.headBytes = headBytes.load(std::memory_order_relaxed);
        s.tailItems = tailItems.load(std::memory_order_relaxed);
        s.tailBytes = tailBytes.load(std::memory_order_relaxed);
        s.noBufFallback = noBufFallback.load(std::memory_order_relaxed);
        s.openFailed = openFailed.load(std::memory_order_relaxed);
        s.skipped = skipped.load(std::memory_order_relaxed);
        s.heldBackMs = heldBackMs.load(std::memory_order_relaxed);
        s.dropped = dropped.load(std::memory_order_relaxed);
        s.pinned = pinned.load(std::memory_order_relaxed);
        s.pinnedPeak = pinnedPeak.load(std::memory_order_relaxed);
        s.headPinnedPeak = headPinnedPeak.load(std::memory_order_relaxed);
        s.tailPinnedPeak = tailPinnedPeak.load(std::memory_order_relaxed);
        s.archiveReads = archiveReads.load(std::memory_order_relaxed);
        s.archiveBytes = archiveBytes.load(std::memory_order_relaxed);
        s.archiveNs = archiveNs.load(std::memory_order_relaxed);
        s.otherReads = otherReads.load(std::memory_order_relaxed);
        s.otherBytes = otherBytes.load(std::memory_order_relaxed);
        s.unlistedReads = unlistedReads.load(std::memory_order_relaxed);
        s.unlistedNs = unlistedNs.load(std::memory_order_relaxed);
        s.unlistedBytes = unlistedBytes.load(std::memory_order_relaxed);
        return s;
    }

    ReadAheadEngine::ReadAheadEngine()
    {
        QueryPerformanceFrequency(&m_qpf);
        if (m_qpf.QuadPart <= 0) m_qpf.QuadPart = 1;
        m_sectorAlignCache.fill(0);
        m_driveKindCache.fill(-1);
    }

    ReadAheadEngine::~ReadAheadEngine()
    {
        EndLoad("destructor", false);
    }

    void ReadAheadEngine::Configure(
        const Config& cfg,
        const std::wstring& storageDir,
        int defaultThreads,
        std::uint64_t defaultSectorAlign,
        const IoDispatch& io,
        NtOpenFn openFn,
        PlayerGridFn playerGridFn,
        MemoryQueryFn memoryQueryFn,
        std::function<bool()> installHooksFn,
        std::function<void()> removeHooksFn)
    {
        m_cfg = cfg;
        m_storageDir = storageDir;
        m_defaultThreads = std::clamp(defaultThreads, 1, 16);
        m_defaultSectorAlign = (defaultSectorAlign >= 4096 && (defaultSectorAlign & (defaultSectorAlign - 1)) == 0 && defaultSectorAlign <= 65536)
                                   ? defaultSectorAlign
                                   : 4096ull;
        m_io = io;
        m_openFn = openFn ? std::move(openFn) : NtOpenFn(OpenFileQuietlyNt);
        {
            SrwExclusiveGuard g(m_gridFnLock);
            m_playerGridFn = std::move(playerGridFn);
        }
        m_memoryQueryFn = memoryQueryFn ? std::move(memoryQueryFn) : MemoryQueryFn(DefaultMemoryQuery);
        m_installHooksFn = std::move(installHooksFn);
        m_removeHooksFn = std::move(removeHooksFn);
    }

    void ReadAheadEngine::SetPlayerGridFn(PlayerGridFn fn)
    {
        SrwExclusiveGuard g(m_gridFnLock);
        m_playerGridFn = std::move(fn);
    }

    std::uint64_t ReadAheadEngine::NowNs() const noexcept
    {
        LARGE_INTEGER t{};
        QueryPerformanceCounter(&t);
        const std::uint64_t ticks = static_cast<std::uint64_t>(t.QuadPart);
        const std::uint64_t freq = static_cast<std::uint64_t>(m_qpf.QuadPart);
        return (ticks / freq) * 1000000000ull + (ticks % freq) * 1000000000ull / freq;
    }

    std::shared_ptr<ReadAheadEngine::LoadSession> ReadAheadEngine::AcquireActiveSession() const noexcept
    {
        if (!m_loading.load(std::memory_order_acquire)) return {};
        SrwSharedGuard g(m_sessionLock);
        return m_activeSession;
    }

    std::uint64_t ReadAheadEngine::GetVolumeSectorAlignCached(const std::wstring& path)
    {
        const wchar_t drive = ExtractDriveLetter(path);
        if (drive < L'A' || drive > L'Z') return m_defaultSectorAlign;
        const std::size_t idx = static_cast<std::size_t>(drive - L'A');
        {
            SrwSharedGuard g(m_volumeCacheLock);
            if (m_sectorAlignCache[idx] != 0) return m_sectorAlignCache[idx];
        }
        const std::uint64_t align = QueryVolumeSectorAlign(path);
        {
            SrwExclusiveGuard g(m_volumeCacheLock);
            m_sectorAlignCache[idx] = align;
        }
        return align;
    }

    DriveKind ReadAheadEngine::GetVolumeDriveKindCached(const std::wstring& path)
    {
        const wchar_t drive = ExtractDriveLetter(path);
        if (drive < L'A' || drive > L'Z') return DriveKind::Unknown;
        const std::size_t idx = static_cast<std::size_t>(drive - L'A');
        {
            SrwSharedGuard g(m_volumeCacheLock);
            if (m_driveKindCache[idx] >= 0) return static_cast<DriveKind>(m_driveKindCache[idx]);
        }
        const DriveKind dk = DetectDriveKind(path);
        {
            SrwExclusiveGuard g(m_volumeCacheLock);
            m_driveKindCache[idx] = static_cast<int>(dk);
        }
        return dk;
    }

    EngineStatsSnapshot ReadAheadEngine::SnapshotStats() const noexcept
    {
        std::shared_ptr<LoadSession> s;
        {
            SrwSharedGuard g(m_sessionLock);
            s = m_activeSession ? m_activeSession : m_lastSession;
        }
        return s ? s->stats.Snapshot() : EngineStatsSnapshot{};
    }

    bool ReadAheadEngine::IsServing() const noexcept
    {
        const auto s = AcquireActiveSession();
        return s && s->serve.load(std::memory_order_acquire);
    }

    MemoryPlan ReadAheadEngine::LastPlan() const
    {
        std::shared_ptr<LoadSession> s;
        {
            SrwSharedGuard g(m_sessionLock);
            s = m_activeSession ? m_activeSession : m_lastSession;
        }
        return s ? s->plan : MemoryPlan{};
    }

    bool ReadAheadEngine::IsFilePrefetchedForTest(const std::wstring& path) const
    {
        const auto sess = AcquireActiveSession();
        if (!sess) return false;
        const std::wstring key = NormalizePathLower(path.c_str());
        std::shared_ptr<File> f;
        {
            SrwSharedGuard g(sess->lock);
            if (auto it = sess->index.find(key); it != sess->index.end()) f = it->second;
        }
        if (!f) return false;
        SrwSharedGuard hg(f->held.lock);
        return f->held.view != nullptr;
    }

    void ReadAheadEngine::ReleaseHeld(const std::shared_ptr<LoadSession>& sess, Held& h)
    {
        const std::uint8_t* v = nullptr;
        std::uint64_t n = 0;
        bool alloc = false;
        {
            SrwExclusiveGuard g(h.lock);
            v = h.view;
            n = h.size;
            alloc = h.isAlloc;
            h.view = nullptr;
            h.size = 0;
            h.isAlloc = false;
            h.identity = {};
        }
        if (v) {
            if (alloc) {
                VirtualFree(const_cast<std::uint8_t*>(v), 0, MEM_RELEASE);
            } else {
                UnmapViewOfFile(v);
            }
            {
                SrwExclusiveGuard wg(sess->windowLock);
                if (alloc) {
                    sess->headPinned = (sess->headPinned >= n) ? (sess->headPinned - n) : 0;
                } else {
                    sess->tailPinned = (sess->tailPinned >= n) ? (sess->tailPinned - n) : 0;
                }
            }
            sess->stats.pinned.fetch_sub(n, std::memory_order_relaxed);
            WakeAllConditionVariable(&sess->windowCv);
        }
    }

    void ReadAheadEngine::ReleaseLater(const std::shared_ptr<LoadSession>& sess, std::shared_ptr<void> owner, Held* h)
    {
        if (!sess || !h) return;
        bool queued = false;
        {
            SrwExclusiveGuard g(sess->reapLock);
            if (sess->reaperAccepting) {
                sess->reapQueue.push_back(ReapItem{ std::move(owner), h });
                queued = true;
            }
        }
        if (queued) {
            WakeConditionVariable(&sess->reapCv);
        }
    }

    void ReadAheadEngine::DrainReap(const std::shared_ptr<LoadSession>& sess)
    {
        std::vector<ReapItem> batch;
        {
            SrwExclusiveGuard g(sess->reapLock);
            batch.swap(sess->reapQueue);
        }
        for (const ReapItem& item : batch) {
            if (item.held) ReleaseHeld(sess, *item.held);
        }
    }

    void ReadAheadEngine::ReaperLoop(std::shared_ptr<LoadSession> sess)
    {
        try {
            for (;;) {
                DrainReap(sess);
                {
                    SrwExclusiveGuard g(sess->reapLock);
                    if (!sess->reaperRun && sess->reapQueue.empty()) {
                        break;
                    }
                    if (sess->reapQueue.empty()) {
                        SleepConditionVariableSRW(&sess->reapCv, &sess->reapLock, 25, 0);
                    }
                }
            }
            DrainReap(sess);
        } catch (...) {
        }
    }

    void ReadAheadEngine::ReleaseAll(const std::shared_ptr<LoadSession>& sess)
    {
        DrainReap(sess);
        for (const WorkItem& it : sess->work) {
            ReleaseHeld(sess, it.part ? it.part->held : it.file->held);
        }
        std::vector<std::shared_ptr<File>> all;
        {
            SrwSharedGuard g(sess->lock);
            all = sess->files;
        }
        for (const auto& f : all) {
            ReleaseHeld(sess, f->held);
            SrwExclusiveGuard pg(f->partsLock);
            if (f->section) {
                ::CloseHandle(f->section);
                f->section = nullptr;
            }
        }
    }

    bool ReadAheadEngine::DropBehindGame(const std::shared_ptr<LoadSession>& sess, bool isHead)
    {
        // Only evict unread views strictly behind the furthest item the game has already opened.
        // Never evict the next file the game is about to read!
        const std::size_t progress = sess->gameProgressIndex.load(std::memory_order_acquire);
        const std::size_t scanLimit = std::min(progress, sess->work.size());
        for (std::size_t i = 0; i < scanLimit; ++i) {
            const WorkItem& it = sess->work[i];
            if (it.head != isHead) continue;
            Held& h = it.part ? it.part->held : it.file->held;
            bool has = false;
            {
                SrwSharedGuard hg(h.lock);
                has = (h.view != nullptr);
            }
            if (has) {
                ReleaseHeld(sess, h);
                sess->stats.dropped.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
        }
        return false;
    }

    void ReadAheadEngine::PublishHeld(
        const std::shared_ptr<LoadSession>& sess,
        Held& h,
        void* view,
        std::uint64_t actualSize,
        std::uint64_t reservedSize,
        bool isAlloc,
        const FileIdentity& identity)
    {
        // Publish view + identity BEFORE bumping aheadItems so any observer seeing aheadItems sees the live buffer.
        {
            SrwExclusiveGuard hg(h.lock);
            h.view = static_cast<const std::uint8_t*>(view);
            h.size = actualSize;
            h.isAlloc = isAlloc;
            h.identity = identity;
        }
        {
            SrwExclusiveGuard wg(sess->windowLock);
            if (isAlloc) {
                sess->headReserved = (sess->headReserved >= reservedSize) ? (sess->headReserved - reservedSize) : 0;
                sess->headPinned += actualSize;
                const std::uint64_t hp = sess->headPinned;
                for (std::uint64_t peak = sess->stats.headPinnedPeak.load(std::memory_order_relaxed);
                     hp > peak && !sess->stats.headPinnedPeak.compare_exchange_weak(peak, hp, std::memory_order_relaxed);) {
                }
            } else {
                sess->tailReserved = (sess->tailReserved >= reservedSize) ? (sess->tailReserved - reservedSize) : 0;
                sess->tailPinned += actualSize;
                const std::uint64_t tp = sess->tailPinned;
                for (std::uint64_t peak = sess->stats.tailPinnedPeak.load(std::memory_order_relaxed);
                     tp > peak && !sess->stats.tailPinnedPeak.compare_exchange_weak(peak, tp, std::memory_order_relaxed);) {
                }
            }
        }

        const std::uint64_t cur = sess->stats.pinned.fetch_add(actualSize, std::memory_order_relaxed) + actualSize;
        for (std::uint64_t peak = sess->stats.pinnedPeak.load(std::memory_order_relaxed);
             cur > peak && !sess->stats.pinnedPeak.compare_exchange_weak(peak, cur, std::memory_order_relaxed);) {
        }
        sess->stats.ahead.fetch_add(actualSize, std::memory_order_relaxed);
        if (isAlloc) {
            sess->stats.headItems.fetch_add(1, std::memory_order_relaxed);
            sess->stats.headBytes.fetch_add(actualSize, std::memory_order_relaxed);
        } else {
            sess->stats.tailItems.fetch_add(1, std::memory_order_relaxed);
            sess->stats.tailBytes.fetch_add(actualSize, std::memory_order_relaxed);
        }
        sess->stats.aheadItems.fetch_add(1, std::memory_order_release);
        WakeAllConditionVariable(&sess->windowCv);
    }

    void* ReadAheadEngine::MapAndPrefetch(
        const std::shared_ptr<LoadSession>& sess, HANDLE section, std::uint64_t offset, std::uint64_t length)
    {
        if (!sess->loading.load(std::memory_order_acquire) || length == 0) return nullptr;
        void* view = MapViewOfFile(
            section,
            FILE_MAP_READ,
            static_cast<DWORD>(offset >> 32),
            static_cast<DWORD>(offset & 0xFFFFFFFFull),
            static_cast<SIZE_T>(length));
        if (!view) return nullptr;

        // Prefetch & touch in bounded 4 MiB strides so EndLoad cancels within milliseconds even on an HDD.
        const auto* base = static_cast<const std::uint8_t*>(view);
        for (std::uint64_t off = 0; off < length; off += kTouchChunkBytes) {
            if (!sess->loading.load(std::memory_order_acquire)) {
                UnmapViewOfFile(view);
                return nullptr;
            }
            const std::uint64_t chunk = std::min<std::uint64_t>(kTouchChunkBytes, length - off);
            WIN32_MEMORY_RANGE_ENTRY range{ const_cast<std::uint8_t*>(base + off), static_cast<SIZE_T>(chunk) };
            PrefetchVirtualMemory(GetCurrentProcess(), 1, &range, 0);
            if (!SafeTouchChunk(base + off, chunk)) {
                UnmapViewOfFile(view);
                return nullptr;
            }
        }
        return view;
    }

    void ReadAheadEngine::WorkerLoop(std::shared_ptr<LoadSession> sess)
    {
        try {
            const std::size_t count = sess->work.size();
            while (sess->loading.load(std::memory_order_acquire)) {
                const std::size_t i = sess->nextWork.fetch_add(1, std::memory_order_relaxed);
                if (i >= count) break;
                const WorkItem& it = sess->work[i];

                // Compute rounded admission size & target pool limit.
                bool useHead = (it.head && sess->plan.effectiveHeadMode > 0 && !it.part);
                std::uint64_t limit = useHead ? sess->plan.effectiveHeadWindow : sess->plan.effectiveTailWindow;
                std::uint64_t estSize = 0;
                if (it.part) {
                    const std::uint64_t alignedStart = (it.part->offset / kViewGranularity) * kViewGranularity;
                    estSize = (it.part->offset - alignedStart) + it.part->length;
                } else {
                    estSize = it.file->listSize;
                    if (useHead) {
                        const std::uint64_t align = GetVolumeSectorAlignCached(it.file->path);
                        estSize = (estSize + (align - 1)) & ~(align - 1);
                    }
                }

                // Never bypass window caps for oversized items.
                if (estSize == 0 || estSize > limit) {
                    sess->stats.skipped.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }

                // Atomic admission & reservation under windowLock (zero multi-worker overshoot!).
                bool admitted = false;
                int waitedMs = 0;
                while (sess->loading.load(std::memory_order_acquire)) {
                    {
                        SrwExclusiveGuard wg(sess->windowLock);
                        const std::uint64_t inUse = useHead
                                                        ? (sess->headPinned + sess->headReserved)
                                                        : (sess->tailPinned + sess->tailReserved);
                        if (inUse + estSize <= limit) {
                            if (useHead) sess->headReserved += estSize;
                            else sess->tailReserved += estSize;
                            admitted = true;
                            break;
                        }
                        if (sess->loading.load(std::memory_order_acquire)) {
                            const std::uint64_t t0 = NowNs();
                            SleepConditionVariableSRW(&sess->windowCv, &sess->windowLock, 15, 0);
                            const std::uint64_t elapsedMs = std::max<std::uint64_t>(1, (NowNs() - t0) / 1000000ull);
                            sess->stats.heldBackMs.fetch_add(elapsedMs, std::memory_order_relaxed);
                            waitedMs += static_cast<int>(elapsedMs);
                        }
                    }
                    if (waitedMs >= 2000) {
                        (void)DropBehindGame(sess, useHead);
                        waitedMs = 0;
                    }
                }
                if (!admitted) break;

                auto releaseReservation = [&]() {
                    if (estSize == 0) return;
                    {
                        SrwExclusiveGuard wg(sess->windowLock);
                        if (useHead) {
                            sess->headReserved = (sess->headReserved >= estSize) ? (sess->headReserved - estSize) : 0;
                        } else {
                            sess->tailReserved = (sess->tailReserved >= estSize) ? (sess->tailReserved - estSize) : 0;
                        }
                    }
                    estSize = 0;
                    WakeAllConditionVariable(&sess->windowCv);
                };

                File* f = it.file.get();
                if (!it.part) {
                    if (f->gameOpened.load(std::memory_order_acquire)) {
                        releaseReservation();
                        sess->stats.skipped.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }

                    if (useHead) {
                        const std::uint64_t align = GetVolumeSectorAlignCached(f->path);
                        std::uint64_t fileSize = 0;
                        FileIdentity id{};
                        bool fallbackUsed = false;
                        ReadBufferStatus status = ReadBufferStatus::Failed;
                        void* buf = ReadFileIntoVirtualAlloc(
                            f->path,
                            sess->plan.effectiveHeadMode,
                            align,
                            std::min(sess->plan.effectiveHeadWindow, estSize + (16ull << 20)),
                            sess->loading,
                            m_openFn,
                            fileSize,
                            id,
                            fallbackUsed,
                            status);
                        if (fallbackUsed) {
                            sess->stats.noBufFallback.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (buf) {
                            const std::uint64_t resAmt = estSize;
                            estSize = 0;
                            PublishHeld(sess, f->held, buf, fileSize, resAmt, true, id);
                            if ((f->gameClosed.load(std::memory_order_acquire) && f->openHandles.load(std::memory_order_acquire) <= 0) ||
                                !sess->loading.load(std::memory_order_acquire)) {
                                ReleaseLater(sess, it.file, &f->held);
                            }
                            continue;
                        }
                        releaseReservation();
                        if (status == ReadBufferStatus::Cancelled || !sess->loading.load(std::memory_order_acquire)) break;
                        sess->stats.openFailed.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }

                    // Tail mapped-view read-ahead
                    HANDLE h = m_openFn(f->path, 0);
                    if (h == INVALID_HANDLE_VALUE || !h) {
                        releaseReservation();
                        sess->stats.openFailed.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    const FileIdentity id = QueryHandleIdentity(h);
                    void* view = nullptr;
                    if (id.valid && id.size > 0 && id.size <= sess->plan.effectiveTailWindow) {
                        if (HANDLE sec = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr)) {
                            view = MapAndPrefetch(sess, sec, 0, id.size);
                            ::CloseHandle(sec);
                        }
                    }
                    ::CloseHandle(h);
                    if (!view) {
                        releaseReservation();
                        if (!sess->loading.load(std::memory_order_acquire)) break;
                        sess->stats.openFailed.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    const std::uint64_t resAmt = estSize;
                    estSize = 0;
                    PublishHeld(sess, f->held, view, id.size, resAmt, false, id);
                    if ((f->gameClosed.load(std::memory_order_acquire) && f->openHandles.load(std::memory_order_acquire) <= 0) ||
                        !sess->loading.load(std::memory_order_acquire)) {
                        ReleaseLater(sess, it.file, &f->held);
                    }
                } else {
                    Part* p = it.part.get();
                    if (p->gameRead.load(std::memory_order_acquire)) {
                        releaseReservation();
                        sess->stats.skipped.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    HANDLE section = nullptr;
                    std::uint64_t fileSize = 0;
                    {
                        SrwExclusiveGuard pg(f->partsLock);
                        if (!f->section && sess->loading.load(std::memory_order_acquire)) {
                            HANDLE h = m_openFn(f->path, 0);
                            if (h != INVALID_HANDLE_VALUE && h) {
                                LARGE_INTEGER sz{};
                                if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0) {
                                    f->listSize = static_cast<std::uint64_t>(sz.QuadPart);
                                    f->section = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
                                }
                                ::CloseHandle(h);
                            }
                        }
                        section = f->section;
                        fileSize = f->listSize;
                    }
                    const std::uint64_t from = (p->offset / kViewGranularity) * kViewGranularity;
                    if (!section || p->length > fileSize || p->offset > fileSize - p->length) {
                        releaseReservation();
                        sess->stats.openFailed.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    const std::uint64_t length = (p->offset + p->length) - from;
                    if (length > sess->plan.effectiveTailWindow) {
                        releaseReservation();
                        sess->stats.skipped.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    void* view = MapAndPrefetch(sess, section, from, length);
                    if (!view) {
                        releaseReservation();
                        if (!sess->loading.load(std::memory_order_acquire)) break;
                        sess->stats.openFailed.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    p->viewOffset = from;
                    const std::uint64_t resAmt = estSize;
                    estSize = 0;
                    PublishHeld(sess, p->held, view, length, resAmt, false, FileIdentity{});
                    if (p->gameRead.load(std::memory_order_acquire) || !sess->loading.load(std::memory_order_acquire)) {
                        ReleaseLater(sess, it.part, &p->held);
                    }
                }
            }
        } catch (...) {
        }
    }

    void ReadAheadEngine::TrackOpen(
        const std::shared_ptr<LoadSession>& sess,
        HANDLE h,
        const wchar_t* name,
        DWORD access,
        DWORD share,
        DWORD disposition,
        DWORD flags)
    {
        if (!sess || h == INVALID_HANDLE_VALUE || !h || !name || !sess->loading.load(std::memory_order_acquire)) return;
        const bool wantsRead = (access & (GENERIC_READ | FILE_READ_DATA)) != 0;
        const bool wantsWrite = (access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;
        if (!wantsRead || wantsWrite || disposition != OPEN_EXISTING) return;
        if (flags & (FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING)) return;
        if (!WantedLoosePath(name)) return;

        // Query file identity + size on the game's already-open handle (avoids disk probes at kPostLoadGame
        // AND catches CreateFileW redirections / file replacements!).
        const FileIdentity identity = QueryHandleIdentity(h);
        const bool shareOk = (share & FILE_SHARE_READ) != 0;

        std::wstring key = NormalizePathLower(name);
        std::shared_ptr<File> f;
        {
            SrwExclusiveGuard g(sess->lock);
            if (!sess->loading.load(std::memory_order_acquire)) return;
            if (auto it = sess->index.find(key); it != sess->index.end()) {
                f = it->second;
            } else {
                f = std::make_shared<File>();
                f->path = name;
                sess->files.push_back(f);
                sess->index.emplace(std::move(key), f);
            }
            if (!f->archive) {
                if (!shareOk) {
                    f->shareEligible.store(false, std::memory_order_relaxed);
                }
                if (identity.valid && identity.size > 0) {
                    f->observedSize.store(identity.size, std::memory_order_relaxed);
                }
                f->gameOpened.store(true, std::memory_order_release);
                if (f->workIndex != SIZE_MAX) {
                    const std::size_t idx = f->workIndex;
                    for (std::size_t cur = sess->gameProgressIndex.load(std::memory_order_relaxed);
                         idx > cur && !sess->gameProgressIndex.compare_exchange_weak(cur, idx, std::memory_order_relaxed);) {
                    }
                }
                f->openHandles.fetch_add(1, std::memory_order_relaxed);
                auto st = std::make_shared<HandleState>();
                st->file = f;
                st->identity = identity;
                st->handedBack = false;
                sess->handles[h] = std::move(st);
            }
        }
    }

    HANDLE ReadAheadEngine::OnCreateFileW(
        LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl)
    {
        HANDLE h = m_io.createFileW(name, access, share, sa, disp, flags, tmpl);
        if (h != INVALID_HANDLE_VALUE) {
            const DWORD savedErr = GetLastError();
            try {
                if (auto sess = AcquireActiveSession()) {
                    TrackOpen(sess, h, name, access, share, disp, flags);
                }
            } catch (...) {
            }
            SetLastError(savedErr);
        }
        return h;
    }

    HANDLE ReadAheadEngine::OnCreateFileA(
        LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE tmpl)
    {
        HANDLE h = m_io.createFileA(name, access, share, sa, disp, flags, tmpl);
        if (h != INVALID_HANDLE_VALUE && name) {
            const DWORD savedErr = GetLastError();
            try {
                if (auto sess = AcquireActiveSession()) {
                    const int needed = MultiByteToWideChar(CP_ACP, 0, name, -1, nullptr, 0);
                    if (needed > 0) {
                        std::wstring wide(static_cast<std::size_t>(needed), L'\0');
                        if (MultiByteToWideChar(CP_ACP, 0, name, -1, wide.data(), needed) > 0) {
                            if (!wide.empty() && wide.back() == L'\0') wide.pop_back();
                            TrackOpen(sess, h, wide.c_str(), access, share, disp, flags);
                        }
                    }
                }
            } catch (...) {
            }
            SetLastError(savedErr);
        }
        return h;
    }

    BOOL ReadAheadEngine::OnCloseHandle(HANDLE h)
    {
        std::shared_ptr<LoadSession> sess;
        std::shared_ptr<HandleState> st;
        try {
            sess = AcquireActiveSession();
            if (sess) {
                bool tracked = false;
                {
                    SrwSharedGuard g(sess->lock);
                    tracked = (sess->handles.find(h) != sess->handles.end()) ||
                              (sess->archiveHandles.find(h) != sess->archiveHandles.end());
                }
                if (tracked) {
                    SrwExclusiveGuard g(sess->lock);
                    if (auto it = sess->handles.find(h); it != sess->handles.end()) {
                        st = it->second;
                    }
                }
            }
        } catch (...) {
        }

        if (st && sess) {
            // Serialize with any in-flight read on this handle BEFORE calling CloseHandle.
            SrwExclusiveGuard ioGuard(st->ioLock);
            const BOOL ok = m_io.closeHandle(h);
            const DWORD err = ok ? 0 : GetLastError();
            if (ok) {
                st->handedBack = true;
                try {
                    {
                        SrwExclusiveGuard g(sess->lock);
                        if (auto it = sess->handles.find(h); it != sess->handles.end() && it->second == st) {
                            sess->handles.erase(it);
                        }
                        sess->archiveHandles.erase(h);
                    }
                    const int remainingHandles = st->file->openHandles.fetch_sub(1, std::memory_order_acq_rel) - 1;
                    // Only release held buffer if the game actually read from this file (ignore zero-read probes).
                    if (remainingHandles <= 0 && st->file->gameBytes.load(std::memory_order_relaxed) > 0) {
                        st->file->gameClosed.store(true, std::memory_order_release);
                        ReleaseLater(sess, st->file, &st->file->held);
                    }
                } catch (...) {
                }
            } else {
                SetLastError(err);
            }
            return ok;
        }

        const BOOL ok = m_io.closeHandle(h);
        const DWORD err = ok ? 0 : GetLastError();
        if (ok && sess) {
            try {
                bool isArch = false;
                {
                    SrwSharedGuard g(sess->lock);
                    isArch = (sess->archiveHandles.find(h) != sess->archiveHandles.end());
                }
                if (isArch) {
                    SrwExclusiveGuard g(sess->lock);
                    sess->archiveHandles.erase(h);
                }
            } catch (...) {
            }
        }
        if (!ok) SetLastError(err);
        return ok;
    }

    BOOL ReadAheadEngine::OnSetFilePointerEx(HANDLE h, LARGE_INTEGER dist, PLARGE_INTEGER newPos, DWORD method)
    {
        // Kernel file pointer is ALWAYS kept live & coherent on every served read, so we simply serialize
        // against any concurrent OnReadFile on the same tracked handle and forward straight to Windows!
        std::shared_ptr<LoadSession> sess;
        std::shared_ptr<HandleState> st;
        try {
            sess = AcquireActiveSession();
            if (sess) {
                SrwSharedGuard g(sess->lock);
                if (auto it = sess->handles.find(h); it != sess->handles.end()) {
                    st = it->second;
                }
            }
        } catch (...) {
        }

        if (!st) {
            return m_io.setFilePointerEx(h, dist, newPos, method);
        }

        SrwExclusiveGuard ioGuard(st->ioLock);
        const BOOL ok = m_io.setFilePointerEx(h, dist, newPos, method);
        if (sess) sess->stats.seeks.fetch_add(1, std::memory_order_relaxed);
        return ok;
    }

    BOOL ReadAheadEngine::OnReadFileEx(
        HANDLE h, LPVOID buf, DWORD n, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr)
    {
        try {
            if (auto sess = AcquireActiveSession()) {
                std::shared_ptr<HandleState> st;
                {
                    SrwSharedGuard g(sess->lock);
                    if (auto it = sess->handles.find(h); it != sess->handles.end()) {
                        st = it->second;
                    }
                }
                if (st) {
                    // Keep entry in sess->handles (with handedBack=true) so OnCloseHandle still decrements openHandles!
                    SrwExclusiveGuard ioGuard(st->ioLock);
                    if (!st->handedBack) {
                        st->handedBack = true;
                        sess->stats.handedBack.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }
        } catch (...) {
        }
        return m_io.readFileEx(h, buf, n, ov, cr);
    }

    std::shared_ptr<ReadAheadEngine::ArchiveHandleState> ReadAheadEngine::ResolveArchiveHandle(
        const std::shared_ptr<LoadSession>& sess, HANDLE h)
    {
        {
            SrwSharedGuard g(sess->lock);
            if (auto it = sess->archiveHandles.find(h); it != sess->archiveHandles.end()) {
                return it->second;
            }
        }

        std::shared_ptr<File> found;
        if (GetFileType(h) == FILE_TYPE_DISK) {
            wchar_t path[1024]{};
            const DWORD n = GetFinalPathNameByHandleW(h, path, static_cast<DWORD>(std::size(path)), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
            if (n > 0 && n < std::size(path)) {
                std::wstring key = NormalizePathLower(path);
                if (EndsWithW(key, L".bsa")) {
                    SrwExclusiveGuard g(sess->lock);
                    if (!sess->loading.load(std::memory_order_acquire)) return {};
                    if (auto have = sess->index.find(key); have != sess->index.end()) {
                        found = have->second;
                    } else {
                        found = std::make_shared<File>();
                        found->path = path;
                        found->archive = true;
                        sess->files.push_back(found);
                        sess->index.emplace(std::move(key), found);
                    }
                    if (!found->archive) found.reset();
                    auto ahs = std::make_shared<ArchiveHandleState>();
                    ahs->file = found;
                    sess->archiveHandles[h] = ahs;
                    return ahs;
                }
            }
        }

        SrwExclusiveGuard g(sess->lock);
        if (sess->loading.load(std::memory_order_acquire)) {
            auto ahs = std::make_shared<ArchiveHandleState>();
            ahs->file = nullptr;
            sess->archiveHandles[h] = ahs;
            return ahs;
        }
        return {};
    }

    BOOL ReadAheadEngine::ReadArchiveHandle(
        const std::shared_ptr<LoadSession>& sess,
        const std::shared_ptr<ArchiveHandleState>& ahs,
        HANDLE h,
        LPVOID buf,
        DWORD n,
        LPDWORD got,
        LPOVERLAPPED ov)
    {
        const std::shared_ptr<File>& f = ahs->file;
        std::uint64_t at = 0;
        BOOL ok = FALSE;
        DWORD err = 0;
        const std::uint64_t t0 = NowNs();

        if (ov) {
            at = (static_cast<std::uint64_t>(ov->OffsetHigh) << 32) | ov->Offset;
            ok = m_io.readFile(h, buf, n, got, ov);
            err = ok ? 0 : GetLastError();
        } else {
            // Serialize position query + synchronous ReadFile on this archive handle so another thread
            // sharing the handle cannot interleave between FILE_CURRENT and ReadFile.
            SrwExclusiveGuard ioGuard(ahs->ioLock);
            LARGE_INTEGER zero{};
            LARGE_INTEGER pos{};
            if (!m_io.setFilePointerEx(h, zero, &pos, FILE_CURRENT)) {
                return m_io.readFile(h, buf, n, got, ov);
            }
            at = static_cast<std::uint64_t>(pos.QuadPart);
            ok = m_io.readFile(h, buf, n, got, ov);
            err = ok ? 0 : GetLastError();
        }

        const std::uint64_t took = NowNs() - t0;
        sess->stats.archiveNs.fetch_add(took, std::memory_order_relaxed);
        sess->stats.archiveReads.fetch_add(1, std::memory_order_relaxed);

        // Only record confirmed transferred byte counts (never guess length on ERROR_IO_PENDING or missing *got).
        if (ok && got && *got > 0) {
            const std::uint64_t len = static_cast<std::uint64_t>(*got);
            sess->stats.archiveBytes.fetch_add(len, std::memory_order_relaxed);
            sess->stats.gameBytes.fetch_add(len, std::memory_order_relaxed);

            std::shared_ptr<Part> done;
            {
                SrwExclusiveGuard pg(f->partsLock);
                if (sess->loading.load(std::memory_order_acquire)) {
                    f->reads.emplace_back(at, len);
                    f->readOrder.push_back(sess->firstRead.fetch_add(1, std::memory_order_relaxed) + 1);
                    auto it = std::upper_bound(f->parts.begin(), f->parts.end(), at, [](std::uint64_t v, const std::shared_ptr<Part>& p) {
                        return v < p->offset;
                    });
                    if (it != f->parts.begin()) {
                        const std::shared_ptr<Part>& p = *(it - 1);
                        const std::uint64_t pEnd = p->offset + p->length;
                        if (at < pEnd) {
                            const std::uint64_t remToEnd = pEnd - at;
                            if (len >= remToEnd || (remToEnd - len) <= 4096) {
                                done = p;
                            }
                        }
                    }
                }
            }
            if (done && !done->gameRead.exchange(true, std::memory_order_acq_rel)) {
                ReleaseLater(sess, done, &done->held);
            }
        }

        if (!ok) SetLastError(err);
        return ok;
    }

    BOOL ReadAheadEngine::OnReadFile(HANDLE h, LPVOID buf, DWORD n, LPDWORD got, LPOVERLAPPED ov)
    {
        std::shared_ptr<LoadSession> sess;
        std::shared_ptr<HandleState> st;
        try {
            sess = AcquireActiveSession();
            if (!sess) {
                return m_io.readFile(h, buf, n, got, ov);
            }
            sess->stats.gameReads.fetch_add(1, std::memory_order_relaxed);
            {
                SrwSharedGuard g(sess->lock);
                if (auto it = sess->handles.find(h); it != sess->handles.end()) {
                    st = it->second;
                }
            }
            if (!st) {
                if (m_cfg.archives && sess->loading.load(std::memory_order_acquire)) {
                    if (auto ahs = ResolveArchiveHandle(sess, h); ahs && ahs->file) {
                        return ReadArchiveHandle(sess, ahs, h, buf, n, got, ov);
                    }
                }
                const BOOL ok = m_io.readFile(h, buf, n, got, ov);
                const DWORD err = ok ? 0 : GetLastError();
                if (ok && got) {
                    sess->stats.gameBytes.fetch_add(*got, std::memory_order_relaxed);
                    sess->stats.otherBytes.fetch_add(*got, std::memory_order_relaxed);
                }
                sess->stats.otherReads.fetch_add(1, std::memory_order_relaxed);
                if (!ok) SetLastError(err);
                return ok;
            }
        } catch (...) {
            return m_io.readFile(h, buf, n, got, ov);
        }

        try {
            SrwExclusiveGuard ioGuard(st->ioLock);
            if (st->handedBack) {
                return m_io.readFile(h, buf, n, got, ov);
            }
            if (ov || !got || !buf) {
                // Keep entry in sess->handles with handedBack=true so OnCloseHandle still decrements openHandles.
                st->handedBack = true;
                sess->stats.handedBack.fetch_add(1, std::memory_order_relaxed);
                return m_io.readFile(h, buf, n, got, ov);
            }

            File* f = st->file.get();
            if (!f->order.load(std::memory_order_relaxed)) {
                std::uint64_t zero = 0;
                f->order.compare_exchange_strong(
                    zero, sess->firstRead.fetch_add(1, std::memory_order_relaxed) + 1, std::memory_order_relaxed);
            }

            const std::uint64_t t0 = NowNs();
            bool served = false;
            DWORD count = 0;
            LARGE_INTEGER curPos{};

            if (sess->serve.load(std::memory_order_acquire) && st->identity.valid) {
                // Query the TRUE live kernel file pointer (coherent with SetFilePointer, DuplicateHandle, and external DLLs).
                LARGE_INTEGER zero{};
                if (m_io.setFilePointerEx(h, zero, &curPos, FILE_CURRENT) && curPos.QuadPart >= 0) {
                    bool identityMismatch = false;
                    {
                        SrwSharedGuard hg(f->held.lock);
                        if (f->held.view) {
                            if (f->held.identity.Matches(st->identity) && f->held.size == st->identity.size) {
                                const std::uint64_t pos = static_cast<std::uint64_t>(curPos.QuadPart);
                                const std::uint64_t avail = (pos < f->held.size) ? (f->held.size - pos) : 0;
                                count = static_cast<DWORD>(std::min<std::uint64_t>(n, avail));
                                served = (count == 0) || SafeCopy(buf, f->held.view + pos, count);
                            } else {
                                identityMismatch = true;
                            }
                        }
                    }
                    if (identityMismatch) {
                        sess->stats.identityMismatches.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }

            if (served) {
                const std::uint64_t k = sess->stats.served.fetch_add(1, std::memory_order_relaxed);
                const bool doCheck =
                    (k < static_cast<std::uint64_t>(m_cfg.compareFirst)) ||
                    (m_cfg.sampleEvery > 0 && (k % static_cast<std::uint64_t>(m_cfg.sampleEvery)) == 0);

                if (doCheck) {
                    sess->stats.checks.fetch_add(1, std::memory_order_relaxed);
                    // Bounded 1 MiB TLS buffer: verifies arbitrarily large reads in chunks without OOM risk.
                    thread_local std::vector<std::uint8_t> tmp;
                    const DWORD firstChunk = std::min<DWORD>(n ? n : 1, kVerifyChunkBytes);
                    if (tmp.size() < firstChunk) tmp.resize(firstChunk);

                    DWORD remainingAsk = n;
                    DWORD realTotal = 0;
                    bool okRead = true;
                    bool mismatch = false;
                    DWORD realErr = 0;

                    // Kernel pointer is already at curPos!
                    do {
                        const DWORD chunkAsk = std::min<DWORD>(remainingAsk, kVerifyChunkBytes);
                        DWORD chunkGot = 0;
                        if (!m_io.readFile(h, tmp.data(), chunkAsk, &chunkGot, nullptr)) {
                            okRead = false;
                            realErr = GetLastError();
                            break;
                        }
                        if (chunkGot > 0) {
                            if (!mismatch) {
                                const bool withinServed = (realTotal <= count) && (chunkGot <= count - realTotal);
                                if (!withinServed || std::memcmp(tmp.data(), static_cast<const std::uint8_t*>(buf) + realTotal, chunkGot) != 0) {
                                    mismatch = true;
                                }
                            }
                            if (mismatch) {
                                std::memcpy(static_cast<std::uint8_t*>(buf) + realTotal, tmp.data(), chunkGot);
                            }
                            realTotal += chunkGot;
                        }
                        remainingAsk -= chunkAsk;
                        if (chunkGot < chunkAsk) break;  // Reached EOF
                    } while (remainingAsk > 0);

                    if (!okRead || mismatch || realTotal != count) {
                        sess->stats.mismatches.fetch_add(1, std::memory_order_relaxed);
                        m_sessionDisabled.store(true, std::memory_order_release);
                        sess->serve.store(false, std::memory_order_release);
                        Log("MISMATCH on %ls at offset %lld: %lu bytes asked, view gave %lu, Windows gave %lu (read ok %d). "
                            "Serving from memory is off for this session; the game got Windows' data.",
                            f->path.c_str(), curPos.QuadPart, n, count, realTotal, okRead ? 1 : 0);
                        if (okRead) {
                            count = realTotal;
                        } else {
                            *got = 0;
                            SetLastError(realErr);
                            return FALSE;
                        }
                    }
                } else if (count > 0) {
                    // Advance the real Windows kernel file pointer so every Win32 API / DLL / DuplicateHandle stays coherent!
                    LARGE_INTEGER nextPos{};
                    nextPos.QuadPart = curPos.QuadPart + static_cast<long long>(count);
                    if (!m_io.setFilePointerEx(h, nextPos, nullptr, FILE_BEGIN)) {
                        // Kernel pointer is still at curPos; fall through cleanly to real ReadFile.
                        served = false;
                    }
                }
            }

            if (served) {
                *got = count;
                sess->stats.servedBytes.fetch_add(count, std::memory_order_relaxed);
                sess->stats.servedNs.fetch_add(NowNs() - t0, std::memory_order_relaxed);
                f->gameBytes.fetch_add(count, std::memory_order_relaxed);
                sess->stats.gameBytes.fetch_add(count, std::memory_order_relaxed);
                return TRUE;
            }

            // Real Windows read path.
            const BOOL ok = m_io.readFile(h, buf, n, got, nullptr);
            const DWORD readErr = ok ? 0 : GetLastError();
            count = (ok && got) ? *got : 0;
            sess->stats.realReads.fetch_add(1, std::memory_order_relaxed);
            sess->stats.realBytes.fetch_add(count, std::memory_order_relaxed);
            const std::uint64_t took = NowNs() - t0;
            sess->stats.realNs.fetch_add(took, std::memory_order_relaxed);
            if (!f->listSize) {
                sess->stats.unlistedReads.fetch_add(1, std::memory_order_relaxed);
                sess->stats.unlistedNs.fetch_add(took, std::memory_order_relaxed);
                sess->stats.unlistedBytes.fetch_add(count, std::memory_order_relaxed);
            }
            f->gameBytes.fetch_add(count, std::memory_order_relaxed);
            sess->stats.gameBytes.fetch_add(count, std::memory_order_relaxed);
            if (!ok) SetLastError(readErr);
            return ok;
        } catch (...) {
            return m_io.readFile(h, buf, n, got, ov);
        }
    }

    bool ReadAheadEngine::LoadWorkFromList(const std::shared_ptr<LoadSession>& sess, const std::wstring& listFileName)
    {
        if (!IsSafeListFilename(listFileName)) return false;
        std::vector<ListEntry> entries;
        if (!ReadListFile(m_storageDir + L"\\" + listFileName, m_cfg.archives, entries)) {
            return false;
        }

        std::uint64_t looseTotal = 0;
        std::uint64_t partTotal = 0;
        std::size_t partCount = 0;

        for (ListEntry& e : entries) {
            std::wstring key = NormalizePathLower(e.path.c_str());
            std::shared_ptr<File> f;
            if (auto have = sess->index.find(key); have != sess->index.end()) {
                f = have->second;
                if (!e.isArchivePart || !f->archive) continue;
            } else {
                f = std::make_shared<File>();
                f->path = std::move(e.path);
                f->archive = e.isArchivePart;
                sess->files.push_back(f);
                sess->index.emplace(std::move(key), f);
            }

            if (e.isArchivePart) {
                // Enforce 64 MiB max single archive part even for legacy/hand-edited lists.
                std::uint64_t curOff = e.offset;
                std::uint64_t remLen = e.length;
                while (remLen > 0) {
                    const std::uint64_t piece = std::min<std::uint64_t>(remLen, kDefaultMaxArchivePartBytes);
                    auto part = std::make_shared<Part>();
                    part->archive = f;
                    part->workIndex = sess->work.size();
                    part->offset = curOff;
                    part->length = piece;
                    part->order = sess->work.size();
                    partTotal += piece;
                    ++partCount;
                    f->parts.push_back(part);
                    sess->work.push_back(WorkItem{ f, part, false });
                    sess->parts.push_back(std::move(part));
                    curOff += piece;
                    remLen -= piece;
                }
            } else {
                f->listSize = e.size;
                f->workIndex = sess->work.size();
                looseTotal += f->listSize;
                sess->work.push_back(WorkItem{ f, nullptr, false });
            }
        }

        for (auto& f : sess->files) {
            std::sort(f->parts.begin(), f->parts.end(), [](const std::shared_ptr<Part>& a, const std::shared_ptr<Part>& b) {
                return a->offset < b->offset;
            });
        }

        Log("list %ls: %zu loose files (%.2f GiB) and %zu archive parts (%.2f GiB)",
            listFileName.c_str(),
            sess->work.size() - partCount,
            looseTotal / 1073741824.0,
            partCount,
            partTotal / 1073741824.0);
        return !sess->work.empty();
    }

    void ReadAheadEngine::PlanHeadTail(const std::shared_ptr<LoadSession>& sess)
    {
        std::vector<PlanItemInput> inputs;
        inputs.reserve(sess->work.size());
        for (const WorkItem& it : sess->work) {
            inputs.push_back(PlanItemInput{ it.part ? it.part->length : it.file->listSize, it.part != nullptr });
        }

        std::uint64_t totalPhys = 0;
        std::uint64_t availPhys = 0;
        std::uint64_t availPage = 0;
        const bool memOk = m_memoryQueryFn(totalPhys, availPhys, availPage);

        sess->plan = ComputeMemoryPlan(m_cfg, totalPhys, availPhys, availPage, inputs, memOk);
        for (std::size_t i = 0; i < sess->work.size(); ++i) {
            sess->work[i].head = sess->plan.isHead[i];
        }

        Log("standby plan: total %.2f GiB, avail %.2f GiB (commit %.2f GiB), headMode %d, headWindow %llu MiB, tailWindow %llu MiB; "
            "head %zu items (%.2f GiB), tail %zu items (%.2f GiB)",
            totalPhys / 1073741824.0,
            availPhys / 1073741824.0,
            availPage / 1073741824.0,
            sess->plan.effectiveHeadMode,
            static_cast<unsigned long long>(sess->plan.effectiveHeadWindow >> 20),
            static_cast<unsigned long long>(sess->plan.effectiveTailWindow >> 20),
            sess->plan.headCount,
            sess->plan.headBytes / 1073741824.0,
            sess->plan.tailCount,
            sess->plan.tailBytes / 1073741824.0);
    }

    void ReadAheadEngine::RecordListForLoad(const std::shared_ptr<LoadSession>& sess)
    {
        if (m_storageDir.empty() || !sess) return;

        struct Line
        {
            std::uint64_t order;
            std::wstring text;
        };
        std::vector<Line> lines;
        std::uint64_t totalLooseRead = 0;
        std::uint64_t keptLooseBytes = 0;
        std::uint64_t keptPartBytes = 0;
        std::size_t looseKept = 0;
        std::size_t partsKept = 0;

        std::vector<std::shared_ptr<File>> filesSnapshot;
        {
            SrwSharedGuard g(sess->lock);
            filesSnapshot = sess->files;
        }

        for (const auto& f : filesSnapshot) {
            if (f->archive) {
                std::vector<std::pair<std::uint64_t, std::uint64_t>> readsCopy;
                std::vector<std::uint64_t> ordersCopy;
                {
                    SrwSharedGuard pg(f->partsLock);
                    readsCopy = f->reads;
                    ordersCopy = f->readOrder;
                }
                const auto merged = CoalesceArchiveReads(readsCopy, ordersCopy, kViewGranularity, kDefaultMaxArchivePartBytes);
                for (const ArchiveReadRange& seg : merged) {
                    wchar_t head[64]{};
                    std::swprintf(head, std::size(head), L"@%llu+%llu\t",
                                  static_cast<unsigned long long>(seg.offset),
                                  static_cast<unsigned long long>(seg.length));
                    lines.push_back(Line{ seg.order, head + f->path });
                    keptPartBytes += seg.length;
                    ++partsKept;
                }
                continue;
            }

            if (!f->shareEligible.load(std::memory_order_relaxed)) continue;
            const std::uint64_t b = f->gameBytes.load(std::memory_order_relaxed);
            const std::uint64_t ord = f->order.load(std::memory_order_relaxed);
            totalLooseRead += b;
            if (!ord || b < m_cfg.minBytes) continue;

            // Use observed size captured from the game's open handle (zero disk re-opens on main thread!).
            std::uint64_t size = f->observedSize.load(std::memory_order_relaxed);
            if (!size) size = f->listSize;
            if (!size || b < (size - size / 10)) continue;

            wchar_t head[32]{};
            std::swprintf(head, std::size(head), L"%llu\t", static_cast<unsigned long long>(size));
            lines.push_back(Line{ ord, head + f->path });
            keptLooseBytes += size;
            ++looseKept;
        }

        if (lines.empty()) {
            Log("nothing worth listing in this load");
            return;
        }

        std::sort(lines.begin(), lines.end(), [](const Line& a, const Line& b) { return a.order < b.order; });

        IndexRow r{};
        r.location = sess->location;
        r.save = sess->base;
        {
            PlayerGridFn gridFn;
            {
                SrwSharedGuard gg(m_gridFnLock);
                gridFn = m_playerGridFn;
            }
            r.hasGrid = gridFn ? gridFn(r.gx, r.gy) : false;
        }
        r.bytes = keptLooseBytes + keptPartBytes;
        r.count = lines.size();
        r.when = static_cast<long long>(_time64(nullptr));

        wchar_t listName[64]{};
        std::swprintf(listName, std::size(listName), L"%llx.list",
                      static_cast<unsigned long long>(r.when) * 1000ull + (GetTickCount64() % 1000ull));
        r.file = listName;

        std::vector<std::wstring> rawLines;
        rawLines.reserve(lines.size());
        for (const Line& l : lines) rawLines.push_back(l.text);

        if (!WriteListFileAtomic(m_storageDir + L"\\" + r.file, rawLines)) {
            Log("could not write %ls", r.file.c_str());
            return;
        }

        // Persist candidate index.tsv FIRST; delete superseded lists ONLY after the new index commits cleanly!
        std::vector<IndexRow> candidateRows = m_rows;
        const auto removed = PruneRowsForInsert(candidateRows, r, m_cfg.maxListsPerLocation);
        candidateRows.push_back(r);

        if (!SaveIndexFile(m_storageDir, candidateRows)) {
            Log("could not save index.tsv; removing uncommitted list %ls", r.file.c_str());
            DeleteFileW((m_storageDir + L"\\" + r.file).c_str());
            return;
        }

        m_rows = std::move(candidateRows);
        for (const std::wstring& oldFile : removed) {
            if (IsSafeListFilename(oldFile) && _wcsicmp(oldFile.c_str(), r.file.c_str()) != 0) {
                DeleteFileW((m_storageDir + L"\\" + oldFile).c_str());
            }
        }

        Log("recorded: %.2f GiB read from loose files; list %ls keeps %zu loose files (%.2f GiB) and %zu archive parts (%.2f GiB), "
            "for location '%ls' cell %s",
            totalLooseRead / 1073741824.0,
            r.file.c_str(),
            looseKept,
            keptLooseBytes / 1073741824.0,
            partsKept,
            keptPartBytes / 1073741824.0,
            sess->location.c_str(),
            r.hasGrid ? (std::to_string(r.gx) + "," + std::to_string(r.gy)).c_str() : "unknown");
    }

    void ReadAheadEngine::EndLoadLocked(const char* reason, bool recordList)
    {
        std::shared_ptr<LoadSession> sess;
        {
            SrwExclusiveGuard sg(m_sessionLock);
            sess = std::move(m_activeSession);
            if (sess) m_lastSession = sess;
        }
        m_loading.store(false, std::memory_order_release);
        if (!sess) return;

        sess->loading.store(false, std::memory_order_release);
        sess->serve.store(false, std::memory_order_release);
        WakeAllConditionVariable(&sess->windowCv);

        if (m_removeHooksFn) {
            m_removeHooksFn();
        }

        // Join all worker threads cleanly before releasing held views/sections.
        for (std::thread& t : sess->workerThreads) {
            if (t.joinable()) t.join();
        }
        sess->workerThreads.clear();

        // Stop accepting new reap items under reapLock and join the reaper thread.
        {
            SrwExclusiveGuard rg(sess->reapLock);
            sess->reaperAccepting = false;
            sess->reaperRun = false;
        }
        WakeAllConditionVariable(&sess->reapCv);
        if (sess->reaperThread.joinable()) {
            sess->reaperThread.join();
        }

        {
            SrwExclusiveGuard g(sess->lock);
            sess->handles.clear();
            sess->archiveHandles.clear();
        }

        const EngineStatsSnapshot s = sess->stats.Snapshot();
        Log("load ends (%s, record=%d): game read %.2f GiB in %llu reads. Loose files: %llu reads (%.2f GiB) answered from memory in %.2f s, "
            "%llu reads (%.2f GiB) by Windows in %.2f s (of those, %llu reads, %.2f GiB, %.2f s on files not in the list); "
            "%llu checked against Windows, MISMATCHES %llu, identityMismatches %llu; %llu seeks, %llu handles handed back. "
            "Archives: %llu reads (%.2f GiB) in %.2f s. Other handles: %llu reads (%.2f GiB)",
            reason,
            recordList ? 1 : 0,
            s.gameBytes / 1073741824.0,
            static_cast<unsigned long long>(s.gameReads),
            static_cast<unsigned long long>(s.served),
            s.servedBytes / 1073741824.0,
            s.servedNs / 1e9,
            static_cast<unsigned long long>(s.realReads),
            s.realBytes / 1073741824.0,
            s.realNs / 1e9,
            static_cast<unsigned long long>(s.unlistedReads),
            s.unlistedBytes / 1073741824.0,
            s.unlistedNs / 1e9,
            static_cast<unsigned long long>(s.checks),
            static_cast<unsigned long long>(s.mismatches),
            static_cast<unsigned long long>(s.identityMismatches),
            static_cast<unsigned long long>(s.seeks),
            static_cast<unsigned long long>(s.handedBack),
            static_cast<unsigned long long>(s.archiveReads),
            s.archiveBytes / 1073741824.0,
            s.archiveNs / 1e9,
            static_cast<unsigned long long>(s.otherReads),
            s.otherBytes / 1073741824.0);

        if (!sess->work.empty()) {
            Log("read-ahead: %llu of %zu items, %.2f GiB (head %llu items %.2f GiB, tail %llu items %.2f GiB, noBufFallback %llu); "
                "%llu left to the game or skipped, %llu could not be opened; "
                "held back %.1f s by the window, peak held %.2f GiB (head %.2f, tail %.2f), %llu views dropped unread",
                static_cast<unsigned long long>(s.aheadItems),
                sess->work.size(),
                s.ahead / 1073741824.0,
                static_cast<unsigned long long>(s.headItems),
                s.headBytes / 1073741824.0,
                static_cast<unsigned long long>(s.tailItems),
                s.tailBytes / 1073741824.0,
                static_cast<unsigned long long>(s.noBufFallback),
                static_cast<unsigned long long>(s.skipped),
                static_cast<unsigned long long>(s.openFailed),
                s.heldBackMs / 1000.0,
                s.pinnedPeak / 1073741824.0,
                s.headPinnedPeak / 1073741824.0,
                s.tailPinnedPeak / 1073741824.0,
                static_cast<unsigned long long>(s.dropped));
        }

        ReleaseAll(sess);
        if (recordList) {
            RecordListForLoad(sess);
        }
    }

    void ReadAheadEngine::BeginLoad(const std::wstring& rawSaveName)
    {
        SrwExclusiveGuard lifeGuard(m_lifecycleLock);
        EndLoadLocked("a new load started", false);

        auto sess = std::make_shared<LoadSession>();
        ParseSaveName(rawSaveName, sess->base, sess->location);
        LoadIndexFile(m_storageDir, m_rows);
        LoadSavesFile(m_storageDir, m_saveGrid);

        const PickResult pick = m_cfg.readAhead
                                    ? PickBestList(m_rows, m_saveGrid, sess->base, sess->location)
                                    : PickResult{};
        if (pick.index >= 0) {
            Log("load starts: %ls, location '%ls'; using list %ls (%ls)",
                sess->base.c_str(), sess->location.c_str(),
                m_rows[pick.index].file.c_str(), pick.reason.c_str());
            if (!LoadWorkFromList(sess, m_rows[pick.index].file)) {
                Log("that list could not be read");
            } else {
                PlanHeadTail(sess);
            }
        } else {
            Log("load starts: %ls, location '%ls'; no list fits (%zu lists known): recording only",
                sess->base.c_str(), sess->location.c_str(), m_rows.size());
        }

        // Install IAT hooks BEFORE enabling m_loading so no partial hook window can ever track a handle
        // before CloseHandle is hooked.
        if (m_installHooksFn && !m_installHooksFn()) {
            Log("[warn] IAT hook installation failed; skipping read-ahead for this load");
            return;
        }

        sess->serve.store(
            m_cfg.serveFromMemory && !sess->work.empty() && !m_sessionDisabled.load(std::memory_order_acquire),
            std::memory_order_release);
        sess->loading.store(true, std::memory_order_release);
        {
            SrwExclusiveGuard rg(sess->reapLock);
            sess->reaperAccepting = true;
            sess->reaperRun = true;
        }

        {
            SrwExclusiveGuard sg(m_sessionLock);
            m_activeSession = sess;
        }
        m_loading.store(true, std::memory_order_release);

        // Determine per-load worker thread count: if auto (cfg.threads == 0) and any asset volume in the list is an HDD,
        // clamp to 1 sequential worker so SSD game + HDD MO2 mods never thrash the HDD!
        int loadThreads = m_defaultThreads;
        if (m_cfg.threads == 0 && !sess->work.empty()) {
            const std::size_t sampleCount = std::min<std::size_t>(sess->work.size(), 8);
            for (std::size_t i = 0; i < sampleCount; ++i) {
                if (GetVolumeDriveKindCached(sess->work[i].file->path) == DriveKind::Hdd) {
                    loadThreads = 1;
                    break;
                }
            }
        }

        try {
            sess->reaperThread = std::thread(&ReadAheadEngine::ReaperLoop, this, sess);
            if (!sess->work.empty()) {
                const int workerCount = std::min<int>(loadThreads, static_cast<int>(sess->work.size()));
                sess->workerThreads.reserve(static_cast<std::size_t>(workerCount));
                for (int i = 0; i < workerCount; ++i) {
                    sess->workerThreads.emplace_back(&ReadAheadEngine::WorkerLoop, this, sess);
                }
            }
        } catch (...) {
            Log("[warn] failed to launch read-ahead worker/reaper threads; tearing down cleanly");
            EndLoadLocked("thread launch failed", false);
        }
    }

    void ReadAheadEngine::EndLoad(const char* reason, bool recordList)
    {
        SrwExclusiveGuard lifeGuard(m_lifecycleLock);
        EndLoadLocked(reason, recordList);
    }

    void ReadAheadEngine::OnSaveGame(const std::wstring& rawSaveName)
    {
        if (m_storageDir.empty()) return;
        PlayerGridFn gridFn;
        {
            SrwSharedGuard gg(m_gridFnLock);
            gridFn = m_playerGridFn;
        }
        if (!gridFn) return;

        std::wstring base;
        std::wstring location;
        ParseSaveName(rawSaveName, base, location);
        if (base.empty()) return;

        int gx = 0;
        int gy = 0;
        if (!gridFn(gx, gy)) return;

        SrwExclusiveGuard lifeGuard(m_lifecycleLock);
        LoadSavesFile(m_storageDir, m_saveGrid);
        m_saveGrid[base] = { gx, gy };
        if (m_saveGrid.size() > 4000) {
            // Deterministic eviction: remove lexicographically smallest key (oldest SaveN / timestamp order).
            auto oldest = m_saveGrid.begin();
            for (auto it = m_saveGrid.begin(); it != m_saveGrid.end(); ++it) {
                if (it->first < oldest->first) oldest = it;
            }
            m_saveGrid.erase(oldest);
        }
        SaveSavesFile(m_storageDir, m_saveGrid);
    }

    void ReadAheadEngine::OnDeleteGame(const std::wstring& rawSaveName)
    {
        if (m_storageDir.empty()) return;
        std::wstring base;
        std::wstring location;
        ParseSaveName(rawSaveName, base, location);
        if (base.empty()) return;

        SrwExclusiveGuard lifeGuard(m_lifecycleLock);
        if (LoadSavesFile(m_storageDir, m_saveGrid)) {
            if (m_saveGrid.erase(base) > 0) {
                SaveSavesFile(m_storageDir, m_saveGrid);
            }
        }
    }
}  // namespace ara
