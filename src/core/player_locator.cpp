#include "player_locator.h"

#include "../common/pe_utils.h"

#include <cmath>
#include <cstring>
#include <vector>

namespace ara
{
    namespace
    {
        std::vector<std::uintptr_t> FindExactStringsInSection(const pe::SectionView& sec, const char* needle)
        {
            std::vector<std::uintptr_t> out;
            if (!sec.data || !needle) return out;
            const std::size_t len = std::strlen(needle);
            if (len == 0 || len + 1 > sec.size) return out;

            for (std::size_t i = 0; i + len < sec.size; ++i) {
                if (sec.data[i] != static_cast<std::uint8_t>(needle[0])) continue;
                if (i > 0 && sec.data[i - 1] != 0) continue;
                if (sec.data[i + len] != 0) continue;
                if (std::memcmp(sec.data + i, needle, len) == 0) {
                    out.push_back(sec.rva + i);
                }
            }
            return out;
        }

        // Decodes a 7-byte RIP-relative LEA (48/4C 8D modrm disp32 where (modrm & 0xC7) == 0x05).
        bool DecodeRipLea(const std::uint8_t* code, std::size_t codeSize, std::uintptr_t textRva, std::size_t pos, std::uintptr_t& outTargetRva) noexcept
        {
            if (pos + 7 > codeSize) return false;
            const std::uint8_t rex = code[pos];
            if (rex != 0x48 && rex != 0x4C) return false;
            if (code[pos + 1] != 0x8D) return false;
            if ((code[pos + 2] & 0xC7) != 0x05) return false;
            std::int32_t disp = 0;
            std::memcpy(&disp, code + pos + 3, sizeof(disp));
            const std::int64_t target = static_cast<std::int64_t>(textRva + pos + 7) + static_cast<std::int64_t>(disp);
            if (target < 0) return false;
            outTargetRva = static_cast<std::uintptr_t>(target);
            return true;
        }

        bool ContainsRva(const std::vector<std::uintptr_t>& rvas, std::uintptr_t v) noexcept
        {
            for (std::uintptr_t r : rvas) {
                if (r == v) return true;
            }
            return false;
        }

        // Finds all Papyrus native function target RVAs registered under (className, funcName):
        //   1. `LEA reg, funcName` paired within [-32, +32] bytes with `LEA reg, className`
        //   2. Followed within [+7, +64] bytes by a unique `LEA reg, <fn in .text>` targeting a candidate callback
        //   3. Rejects ambiguous sites if multiple distinct .text LEAs appear in the window.
        std::vector<std::uintptr_t> FindPapyrusNativeFunc(
            const pe::SectionView& text,
            const pe::SectionView& rdata,
            const char* className,
            const char* funcName)
        {
            std::vector<std::uintptr_t> results;
            const auto classRvas = FindExactStringsInSection(rdata, className);
            const auto funcRvas = FindExactStringsInSection(rdata, funcName);
            if (classRvas.empty() || funcRvas.empty()) return results;

            for (std::size_t i = 0; i + 7 <= text.size; ++i) {
                if (text.data[i + 1] != 0x8D) continue;
                std::uintptr_t target = 0;
                if (!DecodeRipLea(text.data, text.size, text.rva, i, target)) continue;
                if (!ContainsRva(funcRvas, target)) continue;

                // Verify className LEA within [-32, +32] bytes of funcName LEA.
                bool hasClass = false;
                const std::size_t winStart = (i >= 32) ? (i - 32) : 0;
                const std::size_t winEnd = (i + 39 <= text.size) ? (i + 39) : text.size;
                for (std::size_t j = winStart; j + 7 <= winEnd; ++j) {
                    if (j == i) continue;
                    std::uintptr_t clsTarget = 0;
                    if (DecodeRipLea(text.data, text.size, text.rva, j, clsTarget) && ContainsRva(classRvas, clsTarget)) {
                        hasClass = true;
                        break;
                    }
                }
                if (!hasClass) continue;

                // Locate the native C++ callback LEA into .text within [+7, +64] bytes.
                // Require that a single unambiguous .text callback target is loaded in that window.
                const std::size_t fwdEnd = (i + 64 <= text.size) ? (i + 64) : text.size;
                std::uintptr_t uniqueFn = 0;
                int fnCount = 0;
                for (std::size_t j = i + 7; j + 7 <= fwdEnd; ++j) {
                    std::uintptr_t fnTarget = 0;
                    if (!DecodeRipLea(text.data, text.size, text.rva, j, fnTarget)) continue;
                    if (fnTarget >= text.rva && fnTarget + 8 <= text.rva + text.size) {
                        if (fnCount == 0 || fnTarget != uniqueFn) {
                            uniqueFn = fnTarget;
                            ++fnCount;
                        }
                    }
                }
                if (fnCount == 1) {
                    results.push_back(uniqueFn);
                }
            }
            return results;
        }

        // Parses `movss xmm0, dword ptr [r8 + disp8/disp32]; ret`
        //   F3 41 0F 10 40 <disp8> C3
        //   F3 41 0F 10 80 <disp32> C3
        bool ParseGetPositionGetter(const std::uint8_t* fn, std::size_t maxLen, std::size_t& outOffset) noexcept
        {
            if (maxLen >= 7 &&
                fn[0] == 0xF3 && fn[1] == 0x41 && fn[2] == 0x0F && fn[3] == 0x10 && fn[4] == 0x40 &&
                fn[6] == 0xC3) {
                const std::int8_t disp8 = static_cast<std::int8_t>(fn[5]);
                if (disp8 > 0) {
                    outOffset = static_cast<std::size_t>(disp8);
                    return true;
                }
            }
            if (maxLen >= 10 &&
                fn[0] == 0xF3 && fn[1] == 0x41 && fn[2] == 0x0F && fn[3] == 0x10 && fn[4] == 0x80 &&
                fn[9] == 0xC3) {
                std::int32_t disp32 = 0;
                std::memcpy(&disp32, fn + 5, sizeof(disp32));
                if (disp32 > 0 && disp32 < 0x1000) {
                    outOffset = static_cast<std::size_t>(disp32);
                    return true;
                }
            }
            return false;
        }
    }  // namespace

    PlayerLocationInfo ResolvePlayerLocation(const std::uint8_t* imageBase)
    {
        PlayerLocationInfo info{};
        const auto* nt = pe::GetNtHeaders(imageBase);
        if (!nt) {
            info.diagnostic = "invalid PE64 headers";
            return info;
        }

        const pe::SectionView text = pe::FindSection(imageBase, ".text");
        const pe::SectionView rdata = pe::FindSection(imageBase, ".rdata");
        const pe::SectionView dataSec = pe::FindSection(imageBase, ".data");
        if (!text.data || !rdata.data || !dataSec.data) {
            info.diagnostic = "missing .text/.rdata/.data section";
            return info;
        }

        const auto getPlayerFns = FindPapyrusNativeFunc(text, rdata, "Game", "GetPlayer");
        if (getPlayerFns.size() != 1) {
            info.diagnostic = "Game::GetPlayer registration count = " + std::to_string(getPlayerFns.size());
            return info;
        }
        const std::uintptr_t fnRva = getPlayerFns[0];
        const std::size_t fnOff = fnRva - text.rva;
        if (fnOff + 8 > text.size) {
            info.diagnostic = "Game::GetPlayer body out of bounds";
            return info;
        }
        const std::uint8_t* fn = text.data + fnOff;
        if (!(fn[0] == 0x48 && fn[1] == 0x8B && fn[2] == 0x05 && fn[7] == 0xC3)) {
            info.diagnostic = "Game::GetPlayer body did not match mov rax, [rip+disp32]; ret";
            return info;
        }
        std::int32_t disp = 0;
        std::memcpy(&disp, fn + 3, sizeof(disp));
        const std::int64_t singletonSigned = static_cast<std::int64_t>(fnRva + 7) + static_cast<std::int64_t>(disp);
        if (singletonSigned <= 0) {
            info.diagnostic = "Game::GetPlayer singleton RVA negative";
            return info;
        }
        const std::uintptr_t singletonRva = static_cast<std::uintptr_t>(singletonSigned);
        if (singletonRva < dataSec.rva || singletonRva + sizeof(void*) > dataSec.rva + dataSec.size) {
            info.diagnostic = "Game::GetPlayer singleton RVA outside .data section";
            return info;
        }

        const auto posXFns = FindPapyrusNativeFunc(text, rdata, "ObjectReference", "GetPositionX");
        const auto posYFns = FindPapyrusNativeFunc(text, rdata, "ObjectReference", "GetPositionY");
        if (posXFns.size() != 1 || posYFns.size() != 1) {
            info.diagnostic = "ObjectReference::GetPositionX/Y registration not unique";
            return info;
        }

        std::size_t offX = 0;
        std::size_t offY = 0;
        const std::size_t posXOff = posXFns[0] - text.rva;
        const std::size_t posYOff = posYFns[0] - text.rva;
        if (!ParseGetPositionGetter(text.data + posXOff, text.size - posXOff, offX) ||
            !ParseGetPositionGetter(text.data + posYOff, text.size - posYOff, offY)) {
            info.diagnostic = "ObjectReference::GetPositionX/Y body mismatch";
            return info;
        }
        if (offY != offX + 4) {
            info.diagnostic = "ObjectReference X/Y position offsets are not adjacent floats";
            return info;
        }

        info.resolved = true;
        info.playerSingletonRva = singletonRva;
        info.posXOffset = offX;
        info.posYOffset = offY;
        return info;
    }

    bool TryReadPlayerGrid(const PlayerLocationInfo& info, const std::uint8_t* imageBase, int& outGx, int& outGy) noexcept
    {
        if (!info.resolved || !imageBase) return false;
        __try {
            const auto* const* slot = reinterpret_cast<const std::uint8_t* const*>(imageBase + info.playerSingletonRva);
            const std::uint8_t* player = *slot;
            if (!player) return false;
            float x = 0.0f;
            float y = 0.0f;
            std::memcpy(&x, player + info.posXOffset, sizeof(x));
            std::memcpy(&y, player + info.posYOffset, sizeof(y));
            if (!std::isfinite(x) || !std::isfinite(y)) return false;
            if (std::fabs(x) >= 1.0e7f || std::fabs(y) >= 1.0e7f) return false;
            outGx = static_cast<int>(std::floor(x / 4096.0f));
            outGy = static_cast<int>(std::floor(y / 4096.0f));
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }
}  // namespace ara
