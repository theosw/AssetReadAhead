#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace ara
{
    struct PlayerLocationInfo
    {
        bool resolved = false;
        std::uintptr_t playerSingletonRva = 0;  // RVA of PlayerCharacter** inside .data
        std::size_t posXOffset = 0;             // TESObjectREFR::data.location.x offset (0x54 on SE/AE/1.7)
        std::size_t posYOffset = 0;             // TESObjectREFR::data.location.y offset (0x58 on SE/AE/1.7)
        std::string diagnostic;
    };

    // Dynamically resolves PlayerCharacter** singleton RVA and TESObjectREFR X/Y position offsets
    // from Papyrus Game::GetPlayer and ObjectReference::GetPositionX/Y registrations in a PE64 image.
    // Never crashes on unknown binaries; returns resolved=false with a diagnostic on mismatch.
    PlayerLocationInfo ResolvePlayerLocation(const std::uint8_t* imageBase);

    // Reads the player's exterior cell grid (floor(x/4096), floor(y/4096)) under SEH protection.
    // Returns false if info is unresolved, player pointer is null, memory faults, or coordinates are non-finite.
    bool TryReadPlayerGrid(const PlayerLocationInfo& info, const std::uint8_t* imageBase, int& outGx, int& outGy) noexcept;
}  // namespace ara
