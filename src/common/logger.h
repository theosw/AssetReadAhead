#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>

#include "skse_abi.h"

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>

namespace ara
{
    inline bool EnsureDirectoryExists(const std::wstring& path) noexcept
    {
        if (path.empty()) return false;
        if (CreateDirectoryW(path.c_str(), nullptr)) return true;
        const DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) return false;
        const DWORD attrs = GetFileAttributesW(path.c_str());
        return (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
    }

    inline std::wstring ResolveSkseDocumentsDir(std::uint32_t runtimeVersion = 0)
    {
        PWSTR docs = nullptr;
        std::wstring result;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Documents, 0, nullptr, &docs))) {
            const std::uint32_t sub = runtimeVersion & 0xFu;
            const bool isGog = (sub == 1u) || (GetModuleHandleW(L"Galaxy64.dll") != nullptr);
            const bool isEpic = (sub == 2u) || (GetModuleHandleW(L"EOSSDK-Win64-Shipping.dll") != nullptr);
            const wchar_t* gameFolder = L"Skyrim Special Edition";
            if (isGog) gameFolder = L"Skyrim Special Edition GOG";
            else if (isEpic) gameFolder = L"Skyrim Special Edition EPIC";

            const std::wstring myGames = std::wstring(docs) + L"\\My Games";
            const std::wstring gameDir = myGames + L"\\" + gameFolder;
            const std::wstring skseDir = gameDir + L"\\SKSE";
            if (EnsureDirectoryExists(myGames) && EnsureDirectoryExists(gameDir) && EnsureDirectoryExists(skseDir)) {
                result = skseDir;
            }
            CoTaskMemFree(docs);
        }
        return result;
    }

    class Logger
    {
    public:
        std::wstring OpenSkseLog(const wchar_t* filename, std::uint32_t runtimeVersion = 0)
        {
            const std::wstring skseDir = ResolveSkseDocumentsDir(runtimeVersion);
            if (!skseDir.empty()) {
                const std::wstring path = skseDir + L"\\" + filename;
                OpenPath(path.c_str());
            }
            return skseDir;
        }

        bool OpenPath(const wchar_t* path)
        {
            std::lock_guard guard(m_mutex);
            if (m_file) {
                std::fclose(m_file);
                m_file = nullptr;
            }
            m_file = _wfopen(path, L"w");
            return m_file != nullptr;
        }

        void Close()
        {
            std::lock_guard guard(m_mutex);
            if (m_file) {
                std::fclose(m_file);
                m_file = nullptr;
            }
        }

        void Log(const char* fmt, ...)
        {
            va_list args;
            va_start(args, fmt);
            LogV(fmt, args);
            va_end(args);
        }

        void LogV(const char* fmt, va_list args)
        {
            std::lock_guard guard(m_mutex);
            if (!m_file) return;
            SYSTEMTIME t{};
            GetLocalTime(&t);
            std::fprintf(m_file, "[%02u:%02u:%02u.%03u] ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
            std::vfprintf(m_file, fmt, args);
            std::fputc('\n', m_file);
            std::fflush(m_file);
        }

    private:
        std::mutex m_mutex;
        FILE* m_file = nullptr;
    };

    inline Logger& GlobalLogger()
    {
        // Intentionally leaked singleton so ExitProcess never deadlocks if a killed thread held m_mutex.
        static Logger* instance = new Logger();
        return *instance;
    }

    inline void Log(const char* fmt, ...)
    {
        va_list args;
        va_start(args, fmt);
        GlobalLogger().LogV(fmt, args);
        va_end(args);
    }
}  // namespace ara
