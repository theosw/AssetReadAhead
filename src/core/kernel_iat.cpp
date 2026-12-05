#include "kernel_iat.h"

#include <cstring>

namespace ara
{
    namespace
    {
        struct SlotSpec
        {
            const char* name;
            bool required;
        };

        constexpr std::array<SlotSpec, static_cast<std::size_t>(KernelSlotId::Count)> kWantedSlots = {{
            { "CreateFileW", true },
            { "CreateFileA", false },
            { "CloseHandle", true },
            { "ReadFile", true },
            { "ReadFileEx", false },
            { "SetFilePointerEx", true },
        }};

        // Install order: consumers/closers first, opens (CreateFileW/A) last so no handle can be tracked before CloseHandle is hooked.
        constexpr std::array<std::size_t, static_cast<std::size_t>(KernelSlotId::Count)> kInstallOrder = {
            static_cast<std::size_t>(KernelSlotId::CloseHandle),
            static_cast<std::size_t>(KernelSlotId::SetFilePointerEx),
            static_cast<std::size_t>(KernelSlotId::ReadFileEx),
            static_cast<std::size_t>(KernelSlotId::ReadFile),
            static_cast<std::size_t>(KernelSlotId::CreateFileA),
            static_cast<std::size_t>(KernelSlotId::CreateFileW),
        };

        // Uninstall order: opens first, then readers/closers.
        constexpr std::array<std::size_t, static_cast<std::size_t>(KernelSlotId::Count)> kUninstallOrder = {
            static_cast<std::size_t>(KernelSlotId::CreateFileW),
            static_cast<std::size_t>(KernelSlotId::CreateFileA),
            static_cast<std::size_t>(KernelSlotId::ReadFile),
            static_cast<std::size_t>(KernelSlotId::ReadFileEx),
            static_cast<std::size_t>(KernelSlotId::SetFilePointerEx),
            static_cast<std::size_t>(KernelSlotId::CloseHandle),
        };
    }  // namespace

    KernelIatResolution ResolveKernelFileIat(std::uint8_t* imageBase, bool requireNonNullSlotValues)
    {
        KernelIatResolution out{};
        for (std::size_t i = 0; i < kWantedSlots.size(); ++i) {
            out.slots[i].funcName = kWantedSlots[i].name;
            out.slots[i].required = kWantedSlots[i].required;
        }

        const pe::ImportScanResult scan = pe::ScanImports(imageBase);
        if (!scan.ok) {
            out.diagnostic = "PE import scan failed: " + scan.diagnostic;
            return out;
        }
        if (scan.hasMissingOftKernel) {
            out.diagnostic = "kernel import descriptor missing OriginalFirstThunk: " + scan.diagnostic;
            return out;
        }
        if (scan.hasDelayLoadKernel) {
            out.diagnostic = "kernel file API is delay-loaded: " + scan.diagnostic;
            return out;
        }

        for (const pe::ImportEntry& e : scan.entries) {
            if (!pe::IsKernelFileApiDllName(pe::ToLowerAscii(e.dllName))) continue;
            for (std::size_t i = 0; i < kWantedSlots.size(); ++i) {
                if (e.funcName == kWantedSlots[i].name) {
                    if (out.slots[i].iatSlot != nullptr) {
                        out.diagnostic = std::string("duplicate kernel IAT entry for ") + kWantedSlots[i].name;
                        return out;
                    }
                    out.slots[i].dllName = e.dllName;
                    out.slots[i].iatSlot = e.iatSlot;
                    out.slots[i].iatRva = e.iatRva;
                }
            }
        }

        for (std::size_t i = 0; i < kWantedSlots.size(); ++i) {
            if (!out.slots[i].iatSlot) {
                if (kWantedSlots[i].required) {
                    out.diagnostic = std::string("required kernel import not found: ") + kWantedSlots[i].name;
                    return out;
                }
                continue;
            }
            if (requireNonNullSlotValues && *out.slots[i].iatSlot == nullptr) {
                out.diagnostic = std::string("kernel IAT slot is null: ") + kWantedSlots[i].name;
                return out;
            }
        }

        out.ok = true;
        return out;
    }

    bool KernelIatHooker::AtomicCompareExchangeSlot(void** slot, void* newValue, void* expected, void** outPrevious) noexcept
    {
        if (!slot) return false;
        DWORD oldProtect = 0;
        if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
            return false;
        }
        void* prev = InterlockedCompareExchangePointer(slot, newValue, expected);
        DWORD ignored = 0;
        (void)VirtualProtect(slot, sizeof(void*), oldProtect, &ignored);
        if (outPrevious) *outPrevious = prev;
        return true;
    }

    bool KernelIatHooker::Initialize(std::uint8_t* imageBase, bool requireNonNullSlotValues)
    {
        m_initialized = false;
        m_hooked = false;
        m_slotHooked.fill(false);
        m_lastError.clear();
        m_res = ResolveKernelFileIat(imageBase, requireNonNullSlotValues);
        if (!m_res.ok) {
            m_lastError = m_res.diagnostic;
            return false;
        }
        m_initialized = true;
        return true;
    }

    bool KernelIatHooker::Install(const KernelHookTargets& targets)
    {
        if (!m_initialized) {
            m_lastError = "KernelIatHooker not initialized";
            return false;
        }
        if (m_hooked) return true;

        constexpr std::size_t kCount = static_cast<std::size_t>(KernelSlotId::Count);
        for (std::size_t i = 0; i < kCount; ++i) {
            if (!m_res.slots[i].iatSlot) continue;
            if (!targets.hooks[i] || !targets.originals[i]) {
                m_lastError = std::string("null hook or original target for ") + kWantedSlots[i].name;
                return false;
            }
        }

        // Track which slots we newly patch in THIS call so rollback never unhooks a slot
        // that was already kept chained from a previous load.
        std::array<bool, kCount> newlyPatched{};

        for (std::size_t idx : kInstallOrder) {
            if (!m_res.slots[idx].iatSlot) continue;
            // If an earlier Uninstall() skipped this slot because another plugin hooked on top of us
            // (or VirtualProtect failed), our hook is STILL live in the chain and *originals[idx] ALREADY
            // holds our true predecessor. Never re-capture the slot (that would create infinite recursion!).
            if (m_slotHooked[idx]) {
                continue;
            }

            // Plain aligned 64-bit load (never LOCK CMPXCHG on PAGE_READONLY .rdata).
            void* current = *reinterpret_cast<void* volatile*>(m_res.slots[idx].iatSlot);
            if (!current || current == targets.hooks[idx]) {
                m_lastError = std::string("invalid or self-referential IAT slot value for ") + kWantedSlots[idx].name;
                goto rollback;
            }

            // Publish predecessor BEFORE patching so the hook immediately has a valid immutable chain target.
            *targets.originals[idx] = current;
            MemoryBarrier();

            void* prev = nullptr;
            if (!AtomicCompareExchangeSlot(m_res.slots[idx].iatSlot, targets.hooks[idx], current, &prev)) {
                m_lastError = std::string("VirtualProtect failed patching ") + kWantedSlots[idx].name;
                goto rollback;
            }
            if (prev != current) {
                // Another thread changed the slot concurrently; fail cleanly rather than corrupting its chain.
                m_lastError = std::string("concurrent IAT modification while patching ") + kWantedSlots[idx].name;
                goto rollback;
            }

            m_slotHooked[idx] = true;
            newlyPatched[idx] = true;
        }

        m_activeTargets = targets;
        m_hooked = true;
        return true;

    rollback:
        for (std::size_t idx : kUninstallOrder) {
            if (!newlyPatched[idx]) continue;
            void* prev = nullptr;
            if (AtomicCompareExchangeSlot(m_res.slots[idx].iatSlot, *targets.originals[idx], targets.hooks[idx], &prev) &&
                prev == targets.hooks[idx]) {
                m_slotHooked[idx] = false;
            }
        }
        return false;
    }

    std::size_t KernelIatHooker::Uninstall()
    {
        if (!m_hooked) return 0;
        std::size_t keptChained = 0;
        for (std::size_t idx : kUninstallOrder) {
            if (!m_res.slots[idx].iatSlot || !m_slotHooked[idx]) continue;
            void** slot = m_res.slots[idx].iatSlot;
            void* expected = m_activeTargets.hooks[idx];
            void* orig = *m_activeTargets.originals[idx];
            void* prev = nullptr;
            if (AtomicCompareExchangeSlot(slot, orig, expected, &prev) && prev == expected) {
                m_slotHooked[idx] = false;
            } else {
                // Another plugin hooked on top of us (or VirtualProtect failed): leave m_slotHooked[idx] = true
                // so future Install() calls preserve the chain without capturing a recursive pointer.
                ++keptChained;
            }
        }
        m_hooked = false;
        return keptChained;
    }
}  // namespace ara
