#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "../common/pe_utils.h"

#include <array>
#include <cstdint>
#include <string>

namespace ara
{
    enum class KernelSlotId : std::size_t
    {
        CreateFileW = 0,
        CreateFileA = 1,
        CloseHandle = 2,
        ReadFile = 3,
        ReadFileEx = 4,
        SetFilePointerEx = 5,
        Count = 6
    };

    struct KernelSlotInfo
    {
        const char* funcName = nullptr;
        bool required = true;
        std::string dllName;
        void** iatSlot = nullptr;
        std::uintptr_t iatRva = 0;
    };

    struct KernelIatResolution
    {
        bool ok = false;
        std::array<KernelSlotInfo, static_cast<std::size_t>(KernelSlotId::Count)> slots{};
        std::string diagnostic;
    };

    struct KernelHookTargets
    {
        std::array<void*, static_cast<std::size_t>(KernelSlotId::Count)> hooks{};
        std::array<void**, static_cast<std::size_t>(KernelSlotId::Count)> originals{};
    };

    // Dynamically resolves KERNEL32 file I/O IAT slots from a loaded PE64 image.
    // CreateFileW, CloseHandle, ReadFile, SetFilePointerEx are required; CreateFileA and ReadFileEx are optional.
    KernelIatResolution ResolveKernelFileIat(std::uint8_t* imageBase, bool requireNonNullSlotValues = true);

    class KernelIatHooker
    {
    public:
        bool Initialize(std::uint8_t* imageBase, bool requireNonNullSlotValues = true);
        bool Install(const KernelHookTargets& targets);
        std::size_t Uninstall();  // Returns number of slots kept chained because another plugin hooked on top of us.

        bool IsInitialized() const noexcept { return m_initialized; }
        bool IsHooked() const noexcept { return m_hooked; }
        bool IsSlotHooked(KernelSlotId id) const noexcept { return m_slotHooked[static_cast<std::size_t>(id)]; }
        const KernelIatResolution& Resolution() const noexcept { return m_res; }
        const std::string& LastError() const noexcept { return m_lastError; }

    private:
        static bool AtomicCompareExchangeSlot(void** slot, void* newValue, void* expected, void** outPrevious) noexcept;

        KernelIatResolution m_res{};
        KernelHookTargets m_activeTargets{};
        std::array<bool, static_cast<std::size_t>(KernelSlotId::Count)> m_slotHooked{};
        bool m_initialized = false;
        bool m_hooked = false;
        std::string m_lastError;
    };
}  // namespace ara
