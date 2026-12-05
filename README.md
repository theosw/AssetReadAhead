# Asset Read-Ahead

`AssetReadAhead.dll` is an open-source SKSE64 plugin for Skyrim SE `1.5.97`, AE `1.6.x`, and AE `1.7.x`. One DLL covers all three without Address Library, CommonLib, vcpkg, an ESP, or scripts. Nothing is written to your save, and you can add or remove it mid-playthrough.

I built this after profiling Nolvus Awakening save loads and watching the engine read 13 GiB of loose textures, meshes, and `.bsa` slices one small chunk at a time. While Skyrim's loading threads wait on the disk, the CPU sits idle. While the loading threads decompress and parse a chunk, the disk sits idle. Overlapping both cuts save loads nearly in half on large modlists.

## How it works

`AssetReadAhead` only hooks `SkyrimSE.exe`'s file I/O imports between `kPreLoadGame` and `kPostLoadGame`, then unhooks once the load finishes. Gameplay runs untouched.

1. **Record per location.** On every successful save load, the plugin records which loose asset files the game read whole (at least 90% of the file) and which byte ranges of `.bsa` archives it touched, in first-read order. It files the list under the save's location name plus the player's exterior grid cell when available. Failed loads do not overwrite the last good list.
2. **Match on the next load.** When you load a save, the plugin picks the list recorded from that exact save, or the nearest cell within 3 cells of the same location, or the most recent list for that location. Lists live in `Documents\My Games\Skyrim Special Edition\SKSE\AssetReadAhead\<install_id>\` (with separate `GOG` and `EPIC` folders), scoped by a hash of your game directory so separate modlists like LoreRim and Nolvus never collide.
3. **Read ahead without trashing Windows Standby.** Worker threads open listed files through `NtCreateFile` (so MO2's USVFS still redirects them, while `CreateFileW` hooks like ENB never see speculative opens). On 16 GB+ machines, the plugin splits the load into a **Head** and a **Tail** based on available RAM (`KeepReserveMB`, default `4608` MiB). The Head is read into a bounded `VirtualAlloc` pool using `FILE_NO_INTERMEDIATE_BUFFERING` direct DMA (`HeadMode=2`, automatic fallback to sequential buffered reads) so it does not push Windows' Priority-5 Standby cache out of RAM. The Tail uses `MapViewOfFile` + `PrefetchVirtualMemory` so the last several gigabytes stay warm in Windows Standby across consecutive reloads. On 8 GB machines or tight commit headroom, `HeadMode` drops to `0` automatically so only clean, Windows-reclaimable file mappings are used.
4. **Serve held loose files from RAM and verify.** When Skyrim calls `ReadFile` on a held loose file, the plugin checks that the open handle's 128-bit `FILE_ID_INFO`, file size, and change timestamp match the prefetched buffer. If they match, it copies straight from RAM and advances the real kernel file pointer so external DLLs and `SetFilePointer` stay coherent. The first `CompareFirst` reads (default `32`) and then 1 in `SampleEvery` (default `256`) are compared byte for byte against a real Windows `ReadFile`. A single mismatch returns Windows' authentic bytes and disables memory serving for the rest of the session. Archive (`.bsa`) reads are never answered from memory, only read ahead.

## Measured results

The numbers below come from Nolvus Awakening `6.0.22` (`SE 1.5.97`, 3,688 plugins, SATA SSD `E:`, Ryzen 7 5800X3D, 32 GB RAM) using the `0.5` prototype that `1.0.0` productizes:

- **Baseline save load (`Save4` Solitude, quiet Defender).** `44.4 s` reading `12.6 GiB` from disk.
- **With `AssetReadAhead` `0.5` (`HeadMode=2`, default settings).** `24.5 s` to `26.4 s` on steady-state reloads (`-43%`), reading `7.33 GiB` to `9.56 GiB` from disk instead of `13.5 GiB` because ~`6 GiB` of the Tail survived in Windows Priority-5 Standby. With the full Nolvus launch stack, warm `Save4` loads hit `22.2 s`.
- **Interactive gameplay check (`Save5` Solitude, ~10 min play, clean exit).** `9.44 GiB` of loose assets served from memory in `1.72 s`, `0` mismatches, `0` crashes.

Cold first loads of a location record the list rather than speeding up that load. On 64 GB machines where the whole working set already fits in Standby RAM, the Head/Tail planner puts the entire list in the Tail so consecutive reloads stay warm.

## Where it helps and where it does not

- **Helps most.** Heavy modlists with gigabytes of loose textures, meshes, and animations (Nolvus, LoreRim, large Wabbajack lists) on SATA SSD, NVMe, or HDD.
- **Does not cover.** Fast travel and seamless cell transitions (those do not fire `kPreLoadGame`). Small vanilla load orders where saves already load in 2 seconds will not notice much.
- **HDD and low-RAM safety.** When `Threads=0` (default), the plugin checks the storage seek penalty on the game and asset volumes. Spinning HDDs automatically get `1` sequential reader thread so workers do not fight over disk seeks; SSDs and NVMe drives get `2` to `4` threads based on CPU cores. Memory windows scale down automatically from `GlobalMemoryStatusEx`, and machines with `<= 8 GB` RAM or `< 2.5 GiB` free disable private `VirtualAlloc` head buffers automatically.

## Universal version support

`AssetReadAhead.dll` ships with zero Address Library dependency:

- Exports `SKSEPlugin_Version` (`kVersionIndependentEx_NoStructUse` + `kVersionIndependent_Signatures`) for AE `1.6.x` and `1.7.x`, plus `SKSEPlugin_Query` for SE `1.5.97`.
- Walks `SkyrimSE.exe`'s PE64 import table dynamically to locate `CreateFileW`, `CreateFileA` (optional), `CloseHandle`, `ReadFile`, `ReadFileEx` (optional), and `SetFilePointerEx`. Tested against real `1.5.97`, `1.6.1170`, and `1.7.104` binaries.
- Resolves `PlayerCharacter**` and `TESObjectREFR::data.location` dynamically from Papyrus `Game::GetPlayer` and `ObjectReference::GetPositionX`/`GetPositionY` registrations. If a future Skyrim update ever changes those functions, the plugin logs a notice and falls back cleanly to save-name and location matching without exterior cell coordinates.

## Configuration

A default `Data\SKSE\Plugins\AssetReadAhead.ini` is included so MO2's `overwrite` folder stays clean on first run. All keys under `[General]` are optional:

```ini
[General]
Enabled=1
ReadAhead=1
ServeFromMemory=1
Archives=1
Threads=0
WindowMB=2048
HeadMode=2
HeadWindowMB=1536
KeepReserveMB=4608
KeepTailMB=0
MinKB=0
CompareFirst=32
SampleEvery=256
MaxListsPerLocation=8
```

Logs and recorded lists live under:
- Steam: `Documents\My Games\Skyrim Special Edition\SKSE\AssetReadAhead.log` and `...\SKSE\AssetReadAhead\<install_id>\`
- GOG: `Documents\My Games\Skyrim Special Edition GOG\SKSE\AssetReadAhead.log`
- Epic: `Documents\My Games\Skyrim Special Edition EPIC\SKSE\AssetReadAhead.log`

Deleting the `AssetReadAhead\<install_id>\` folder is always safe; it only costs one recording load.

## Compatibility

- **Faster Save & Startup Loading (`FasterSaveAndStartupLoading.dll`).** Complementary. `PluginFileMap` accelerates `.esm`/`.esp`/`.esl` C stdio re-reads, while `AssetReadAhead` prefetches loose assets and `.bsa` ranges via Win32 `ReadFile`. Tested together on Nolvus Awakening.
- **ENB, Reshade, and MO2 USVFS.** Tested together. Speculative opens use `NtCreateFile`, which USVFS redirects normally while staying invisible to `CreateFileW` hooks. If another plugin hooks a kernel IAT slot mid-load, `AssetReadAhead` leaves that slot safely chained and never re-captures it on subsequent loads.
- **SSE Engine Fixes, LoadAccel, S.L.A.C.K., Hardware Texture Streaming.** Touch separate engine layers and work alongside `AssetReadAhead`.

## Building and testing

Requirements: Visual Studio 2022 (C++ desktop workload), CMake 3.21+, and Python 3 with `pefile` (`pip install pefile`) for packaging verification.

Optional real-image binary checks read `ARA_TEST_MEMDUMP_1597`, `ARA_TEST_EXE_1597`, `ARA_TEST_EXE_161170`, and `ARA_TEST_EXE_17104`.

```powershell
# Build Release DLL (/W4 /WX, 0 warnings) and run all 3 CTest suites
.\build.ps1

# Verify exports, CodeView PDB basename/GUID/age, and pack MO2-ready ZIPs into dist\
.\package.ps1
```

## License

MIT. See [LICENSE](LICENSE).
