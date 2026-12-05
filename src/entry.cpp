// AssetReadAhead 1.0.0: universal SKSE64 plugin for Skyrim SE 1.5.97, AE 1.6.x, and AE 1.7.x.
// Zero CommonLib or Address Library dependency; dynamic PE IAT walker + structural player resolver.

#include "common/ini.h"
#include "common/logger.h"
#include "common/pe_utils.h"
#include "common/skse_abi.h"
#include "core/config.h"
#include "core/kernel_iat.h"
#include "core/list_store.h"
#include "core/memory_plan.h"
#include "core/player_locator.h"
#include "core/read_ahead_engine.h"

#include <cstdint>
#include <string>
#include <thread>

namespace
{
    // Intentionally leaked singletons so ExitProcess never hangs on a destroyed SRWLOCK.
    ara::ReadAheadEngine& Engine()
    {
        static auto* instance = new ara::ReadAheadEngine();
        return *instance;
    }

    ara::KernelIatHooker& Hooker()
    {
        static auto* instance = new ara::KernelIatHooker();
        return *instance;
    }

    std::uint8_t* g_exeBase = nullptr;
    ara::PlayerLocationInfo g_playerLoc{};

    HANDLE WINAPI h_CreateFileW(LPCWSTR n, DWORD a, DWORD s, LPSECURITY_ATTRIBUTES sa, DWORD d, DWORD f, HANDLE t)
    {
        try {
            return Engine().OnCreateFileW(n, a, s, sa, d, f, t);
        } catch (...) {
            return Engine().MutableIoDispatch().createFileW(n, a, s, sa, d, f, t);
        }
    }

    HANDLE WINAPI h_CreateFileA(LPCSTR n, DWORD a, DWORD s, LPSECURITY_ATTRIBUTES sa, DWORD d, DWORD f, HANDLE t)
    {
        try {
            return Engine().OnCreateFileA(n, a, s, sa, d, f, t);
        } catch (...) {
            return Engine().MutableIoDispatch().createFileA(n, a, s, sa, d, f, t);
        }
    }

    BOOL WINAPI h_CloseHandle(HANDLE h)
    {
        try {
            return Engine().OnCloseHandle(h);
        } catch (...) {
            return Engine().MutableIoDispatch().closeHandle(h);
        }
    }

    BOOL WINAPI h_ReadFile(HANDLE h, LPVOID b, DWORD n, LPDWORD got, LPOVERLAPPED ov)
    {
        try {
            return Engine().OnReadFile(h, b, n, got, ov);
        } catch (...) {
            return Engine().MutableIoDispatch().readFile(h, b, n, got, ov);
        }
    }

    BOOL WINAPI h_ReadFileEx(HANDLE h, LPVOID b, DWORD n, LPOVERLAPPED ov, LPOVERLAPPED_COMPLETION_ROUTINE cr)
    {
        try {
            return Engine().OnReadFileEx(h, b, n, ov, cr);
        } catch (...) {
            return Engine().MutableIoDispatch().readFileEx(h, b, n, ov, cr);
        }
    }

    BOOL WINAPI h_SetFilePointerEx(HANDLE h, LARGE_INTEGER dist, PLARGE_INTEGER newPos, DWORD method)
    {
        try {
            return Engine().OnSetFilePointerEx(h, dist, newPos, method);
        } catch (...) {
            return Engine().MutableIoDispatch().setFilePointerEx(h, dist, newPos, method);
        }
    }

    std::wstring WidenSksePayload(const void* data, std::uint32_t dataLen)
    {
        if (!data || dataLen == 0) return {};
        const char* p = static_cast<const char*>(data);
        std::size_t len = dataLen;
        while (len > 0 && p[len - 1] == '\0') --len;
        if (len == 0) return {};

        const int needed = MultiByteToWideChar(CP_UTF8, 0, p, static_cast<int>(len), nullptr, 0);
        if (needed <= 0) return {};
        std::wstring out(static_cast<std::size_t>(needed), L'\0');
        const int written = MultiByteToWideChar(CP_UTF8, 0, p, static_cast<int>(len), out.data(), needed);
        out.resize(written > 0 ? static_cast<std::size_t>(written) : 0);
        return out;
    }

    void LogRuntimeBanner(const ara::skse::SKSEInterface* skse)
    {
        const std::uint32_t rv = skse ? skse->runtimeVersion : 0;
        const unsigned major = (rv >> 24) & 0xFFu;
        const unsigned minor = (rv >> 16) & 0xFFu;
        const unsigned build = (rv >> 4) & 0xFFFu;
        const unsigned sub = rv & 0xFu;
        ara::Log("AssetReadAhead %s (MIT), runtime %u.%u.%u.%u (0x%08X), skse 0x%08X",
                 ara::skse::kPluginVersionString, major, minor, build, sub, rv,
                 skse ? skse->skseVersion : 0);
    }

    const char* DriveKindLabel(ara::DriveKind k) noexcept
    {
        switch (k) {
            case ara::DriveKind::SsdOrNvme: return "SSD/NVMe";
            case ara::DriveKind::Hdd: return "HDD";
            default: return "unknown";
        }
    }

    void TryResolvePlayerLocator(const char* phase)
    {
        if (g_playerLoc.resolved || !g_exeBase) return;
        g_playerLoc = ara::ResolvePlayerLocation(g_exeBase);
        if (g_playerLoc.resolved) {
            Engine().SetPlayerGridFn([](int& gx, int& gy) {
                return ara::TryReadPlayerGrid(g_playerLoc, g_exeBase, gx, gy);
            });
            ara::Log("resolved player locator at %s: PlayerCharacter** +0x%llX, location offset +0x%zX/+0x%zX",
                     phase,
                     static_cast<unsigned long long>(g_playerLoc.playerSingletonRva),
                     g_playerLoc.posXOffset,
                     g_playerLoc.posYOffset);
        } else {
            ara::Log("[info] player grid locator unavailable at %s (%s); using save-name and location matching only",
                     phase,
                     g_playerLoc.diagnostic.c_str());
        }
    }

    void OnSkseMessage(ara::skse::SKSEMessage* m)
    {
        if (!m) return;
        try {
            switch (m->type) {
                case ara::skse::kMessage_DataLoaded:
                    if (!g_playerLoc.resolved) {
                        TryResolvePlayerLocator("kDataLoaded");
                    }
                    break;
                case ara::skse::kMessage_PreLoadGame:
                    Engine().BeginLoad(WidenSksePayload(m->data, m->dataLen));
                    break;
                case ara::skse::kMessage_PostLoadGame: {
                    // SKSE passes load-success boolean in m->data (non-null = succeeded, null = failed load).
                    const bool loadSucceeded = (m->data != nullptr);
                    Engine().EndLoad(loadSucceeded ? "kPostLoadGame" : "kPostLoadGame(failed)", loadSucceeded);
                    break;
                }
                case ara::skse::kMessage_NewGame:
                    Engine().EndLoad("kNewGame", false);
                    break;
                case ara::skse::kMessage_SaveGame:
                    if (m->data && m->dataLen) {
                        Engine().OnSaveGame(WidenSksePayload(m->data, m->dataLen));
                    }
                    break;
                case ara::skse::kMessage_DeleteGame:
                    if (m->data && m->dataLen) {
                        Engine().OnDeleteGame(WidenSksePayload(m->data, m->dataLen));
                    }
                    break;
                default:
                    break;
            }
        } catch (...) {
            ara::Log("[warn] unexpected exception caught in SKSE message handler (type=%u)", m->type);
        }
    }
}  // namespace

extern "C" {

// Signature-scanning + struct-independent: SKSE 2.2.x and 2.3.x load this DLL without Address Library.
__declspec(dllexport) ara::skse::SKSEPluginVersionData SKSEPlugin_Version = {
    ara::skse::SKSEPluginVersionData::kVersion,
    ara::skse::kPluginVersion,
    "AssetReadAhead",
    "Theo",
    "",
    ara::skse::SKSEPluginVersionData::kVersionIndependentEx_NoStructUse,
    ara::skse::SKSEPluginVersionData::kVersionIndependent_Signatures,
    { 0 },
    0,
};

__declspec(dllexport) bool SKSEPlugin_Query(const ara::skse::SKSEInterface* skse, ara::skse::PluginInfo* info)
{
    if (!info) return false;
    info->infoVersion = ara::skse::PluginInfo::kInfoVersion;
    info->name = "AssetReadAhead";
    info->version = ara::skse::kPluginVersion;
    return skse && !skse->isEditor;
}

__declspec(dllexport) bool SKSEPlugin_Load(const ara::skse::SKSEInterface* skse)
{
    try {
        const std::wstring skseRoot =
            ara::GlobalLogger().OpenSkseLog(L"AssetReadAhead.log", skse ? skse->runtimeVersion : 0);
        LogRuntimeBanner(skse);

        if (!skse || skse->isEditor) {
            ara::Log("editor or null SKSE interface: nothing installed");
            return true;
        }

        const std::wstring gameDir = ara::ini::GetExecutableDir();
        const std::wstring iniPath = gameDir + L"\\Data\\SKSE\\Plugins\\AssetReadAhead.ini";
        const ara::Config cfg = ara::LoadConfigFromIni(iniPath);
        if (!cfg.enabled) {
            ara::Log("Enabled=0 in AssetReadAhead.ini: nothing installed");
            return true;
        }

        if (skseRoot.empty()) {
            ara::Log("[warn] Documents\\My Games SKSE folder unavailable: nothing installed");
            return true;
        }

        if (!ara::InitNtOpenFunctions()) {
            ara::Log("[warn] ntdll NtCreateFile entry points not found: nothing installed");
            return true;
        }

        g_exeBase = reinterpret_cast<std::uint8_t*>(GetModuleHandleW(nullptr));
        if (!Hooker().Initialize(g_exeBase, true)) {
            ara::Log("[warn] KERNEL32 IAT resolution failed (%s): nothing installed", Hooker().LastError().c_str());
            return true;
        }

        const auto& slots = Hooker().Resolution().slots;
        ara::Log("resolved kernel IAT slots: CreateFileW +0x%llX (%s), CreateFileA +0x%llX, CloseHandle +0x%llX, "
                 "ReadFile +0x%llX, ReadFileEx +0x%llX, SetFilePointerEx +0x%llX",
                 static_cast<unsigned long long>(slots[0].iatRva), slots[0].dllName.c_str(),
                 static_cast<unsigned long long>(slots[1].iatRva),
                 static_cast<unsigned long long>(slots[2].iatRva),
                 static_cast<unsigned long long>(slots[3].iatRva),
                 static_cast<unsigned long long>(slots[4].iatRva),
                 static_cast<unsigned long long>(slots[5].iatRva));

        const std::wstring installId = ara::ComputeInstallId(gameDir);
        const std::wstring araRoot = skseRoot + L"\\AssetReadAhead";
        const std::wstring storageDir = araRoot + L"\\" + installId;
        if (!ara::EnsureDirectoryExists(araRoot) || !ara::EnsureDirectoryExists(storageDir)) {
            ara::Log("[warn] could not create storage directory %ls (err=%lu): nothing installed",
                     storageDir.c_str(), static_cast<unsigned long>(GetLastError()));
            return true;
        }

        const ara::DriveKind drive = ara::DetectDriveKind(gameDir);
        const std::uint64_t sectorAlign = ara::QueryVolumeSectorAlign(gameDir);
        const unsigned logicalCores = std::thread::hardware_concurrency();
        const int workerThreads = ara::ChooseWorkerThreads(cfg.threads, drive, logicalCores);

        ara::IoDispatch initialIo{};
        initialIo.createFileW = &::CreateFileW;
        initialIo.createFileA = &::CreateFileA;
        initialIo.closeHandle = &::CloseHandle;
        initialIo.readFile = &::ReadFile;
        initialIo.readFileEx = &::ReadFileEx;
        initialIo.setFilePointerEx = &::SetFilePointerEx;

        auto installFn = []() -> bool {
            auto& io = Engine().MutableIoDispatch();
            ara::KernelHookTargets targets{};
            targets.hooks = {
                reinterpret_cast<void*>(&h_CreateFileW),
                reinterpret_cast<void*>(&h_CreateFileA),
                reinterpret_cast<void*>(&h_CloseHandle),
                reinterpret_cast<void*>(&h_ReadFile),
                reinterpret_cast<void*>(&h_ReadFileEx),
                reinterpret_cast<void*>(&h_SetFilePointerEx),
            };
            targets.originals = {
                reinterpret_cast<void**>(&io.createFileW),
                reinterpret_cast<void**>(&io.createFileA),
                reinterpret_cast<void**>(&io.closeHandle),
                reinterpret_cast<void**>(&io.readFile),
                reinterpret_cast<void**>(&io.readFileEx),
                reinterpret_cast<void**>(&io.setFilePointerEx),
            };
            return Hooker().Install(targets);
        };

        auto removeFn = []() {
            const std::size_t skipped = Hooker().Uninstall();
            if (skipped > 0) {
                ara::Log("[info] %zu IAT slot(s) were chained by another plugin during load and left safely chained", skipped);
            }
        };

        Engine().Configure(
            cfg,
            storageDir,
            workerThreads,
            sectorAlign,
            initialIo,
            ara::OpenFileQuietlyNt,
            {},
            {},
            std::move(installFn),
            std::move(removeFn));

        TryResolvePlayerLocator("SKSEPlugin_Load");

        auto* msg = static_cast<ara::skse::SKSEMessagingInterface*>(skse->QueryInterface(ara::skse::kInterface_Messaging));
        if (!msg || !msg->RegisterListener || !msg->RegisterListener(skse->GetPluginHandle(), "SKSE", OnSkseMessage)) {
            ara::Log("[warn] SKSE messaging interface unavailable: nothing installed");
            return true;
        }

        ara::Log("installed: read-ahead %s (threads %d [cfg %d, drive %s, cores %u], sectorAlign %llu B, "
                 "window %llu MiB, headMode %d, headWindow %llu MiB, keepReserve %llu MiB, archives %s), "
                 "serve from memory %s (first %d reads checked, then 1 in %d), lists in %ls",
                 cfg.readAhead ? "on" : "off",
                 workerThreads,
                 cfg.threads,
                 DriveKindLabel(drive),
                 logicalCores,
                 static_cast<unsigned long long>(sectorAlign),
                 static_cast<unsigned long long>(cfg.windowBytes >> 20),
                 cfg.headMode,
                 static_cast<unsigned long long>(cfg.headWindowBytes >> 20),
                 static_cast<unsigned long long>(cfg.keepReserveBytes >> 20),
                 cfg.archives ? "on" : "off",
                 cfg.serveFromMemory ? "on" : "off",
                 cfg.compareFirst,
                 cfg.sampleEvery,
                 storageDir.c_str());
    } catch (...) {
        ara::Log("[warn] unexpected exception during SKSEPlugin_Load");
    }

    return true;
}

}  // extern "C"
