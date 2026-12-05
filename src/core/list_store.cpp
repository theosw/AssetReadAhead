#include "list_store.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <io.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <cwctype>

namespace ara
{
    namespace
    {
        std::wstring SanitizeTsvField(const std::wstring& s)
        {
            std::wstring out;
            out.reserve(s.size());
            for (wchar_t c : s) {
                if (c == L'\t' || c == L'\r' || c == L'\n') out.push_back(L' ');
                else out.push_back(c);
            }
            return out;
        }

        // Reads a complete logical line of arbitrary length without splitting long paths.
        bool ReadCompleteWideLine(FILE* in, std::wstring& outLine)
        {
            outLine.clear();
            wchar_t chunk[2048];
            bool any = false;
            while (std::fgetws(chunk, static_cast<int>(std::size(chunk)), in)) {
                any = true;
                outLine.append(chunk);
                if (!outLine.empty() && outLine.back() == L'\n') break;
            }
            while (!outLine.empty() && (outLine.back() == L'\n' || outLine.back() == L'\r')) {
                outLine.pop_back();
            }
            return any;
        }

        bool WriteWideLinesAtomic(const std::wstring& destPath, const std::vector<std::wstring>& lines)
        {
            wchar_t suffix[48]{};
            std::swprintf(suffix, std::size(suffix), L".tmp.%lu.%llu",
                          static_cast<unsigned long>(GetCurrentThreadId()),
                          static_cast<unsigned long long>(GetTickCount64()));
            const std::wstring tmpPath = destPath + suffix;
            FILE* out = _wfopen(tmpPath.c_str(), L"w, ccs=UTF-8");
            if (!out) return false;
            bool ok = true;
            for (const std::wstring& line : lines) {
                if (std::fwprintf(out, L"%ls\n", line.c_str()) < 0) {
                    ok = false;
                    break;
                }
            }
            if (ok && std::fflush(out) != 0) ok = false;
            if (ok) {
                const int fd = _fileno(out);
                if (fd >= 0) {
                    (void)_commit(fd);
                }
            }
            if (std::fclose(out) != 0) ok = false;
            if (!ok) {
                DeleteFileW(tmpPath.c_str());
                return false;
            }
            if (!MoveFileExW(tmpPath.c_str(), destPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                DeleteFileW(tmpPath.c_str());
                return false;
            }
            return true;
        }
    }  // namespace

    std::wstring NormalizePathLower(const wchar_t* s)
    {
        if (!s) return {};
        std::wstring k(s);
        for (wchar_t& c : k) {
            c = (c == L'/') ? L'\\' : static_cast<wchar_t>(std::towlower(c));
        }
        return k;
    }

    bool EndsWithW(const std::wstring& s, const wchar_t* tail)
    {
        const std::size_t n = std::wcslen(tail);
        return s.size() >= n && s.compare(s.size() - n, n, tail) == 0;
    }

    bool WantedLoosePath(const wchar_t* path)
    {
        if (!path) return false;
        const wchar_t* dot = std::wcsrchr(path, L'.');
        if (!dot) return false;
        const wchar_t* slash1 = std::wcsrchr(path, L'\\');
        const wchar_t* slash2 = std::wcsrchr(path, L'/');
        const wchar_t* lastSlash = (slash1 > slash2) ? slash1 : slash2;
        if (lastSlash && dot < lastSlash) return false;

        static const wchar_t* const kExcluded[] = {
            L".esp", L".esm", L".esl", L".bsa", L".ini", L".log", L".ess", L".skse",
            L".txt", L".json", L".list", L".tsv", L".toml", L".xml", L".yaml", L".dll"
        };
        for (const wchar_t* ext : kExcluded) {
            if (_wcsicmp(dot, ext) == 0) return false;
        }
        return true;
    }

    // Strictly validates generated list basenames: ^[0-9a-fA-F]{1,16}\.list$ (prevents path traversal).
    bool IsSafeListFilename(const std::wstring& fileName) noexcept
    {
        constexpr std::size_t kExtLen = 5;  // ".list"
        if (fileName.size() <= kExtLen || fileName.size() > 16 + kExtLen) return false;
        const std::size_t stemLen = fileName.size() - kExtLen;
        if (fileName.compare(stemLen, kExtLen, L".list") != 0) return false;
        for (std::size_t i = 0; i < stemLen; ++i) {
            const wchar_t c = fileName[i];
            const bool isHex = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
            if (!isHex) return false;
        }
        return true;
    }

    std::wstring ComputeInstallId(const std::wstring& gameDir)
    {
        const std::wstring norm = NormalizePathLower(gameDir.c_str());
        std::uint64_t h = 0xCBF29CE484222325ull;
        for (wchar_t c : norm) {
            h ^= static_cast<std::uint16_t>(c);
            h *= 0x100000001B3ull;
        }
        wchar_t id[32]{};
        std::swprintf(id, std::size(id), L"%016llx", static_cast<unsigned long long>(h));
        return id;
    }

    void ParseSaveName(const std::wstring& raw, std::wstring& outBase, std::wstring& outLocation)
    {
        outBase = raw;
        const auto slash = outBase.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            outBase = outBase.substr(slash + 1);
        }
        if (outBase.size() > 4 && _wcsicmp(outBase.c_str() + outBase.size() - 4, L".ess") == 0) {
            outBase.resize(outBase.size() - 4);
        }
        outLocation.clear();

        std::vector<std::wstring> tokens;
        std::size_t a = 0;
        for (;;) {
            const auto u = outBase.find(L'_', a);
            tokens.push_back(outBase.substr(a, (u == std::wstring::npos) ? std::wstring::npos : (u - a)));
            if (u == std::wstring::npos) break;
            a = u + 1;
        }
        const auto allDigits = [](const std::wstring& s) {
            return !s.empty() && std::all_of(s.begin(), s.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
        };
        if (tokens.size() < 9) return;
        const std::size_t n = tokens.size();
        if (!allDigits(tokens[n - 1]) || !allDigits(tokens[n - 2]) ||
            tokens[n - 3].size() != 14 || !allDigits(tokens[n - 3]) ||
            !allDigits(tokens[n - 4])) {
            return;
        }
        std::wstring loc;
        for (std::size_t i = 4; i + 4 < n; ++i) {
            if (!loc.empty()) loc.push_back(L'_');
            loc += tokens[i];
        }
        outLocation = NormalizePathLower(loc.c_str());
    }

    std::vector<ArchiveReadRange> CoalesceArchiveReads(
        const std::vector<std::pair<std::uint64_t, std::uint64_t>>& reads,
        const std::vector<std::uint64_t>& orders,
        std::uint64_t mergeGap,
        std::uint64_t maxPartBytes)
    {
        std::vector<ArchiveReadRange> out;
        const std::size_t n = std::min(reads.size(), orders.size());
        if (n == 0) return out;

        const std::uint64_t cap = (maxPartBytes >= kViewGranularity) ? maxPartBytes : 0;

        std::vector<std::size_t> idx(n);
        for (std::size_t i = 0; i < n; ++i) idx[i] = i;
        std::sort(idx.begin(), idx.end(), [&](std::size_t a, std::size_t b) {
            if (reads[a].first != reads[b].first) return reads[a].first < reads[b].first;
            return reads[a].second > reads[b].second;
        });

        for (std::size_t i = 0; i < n;) {
            const std::uint64_t start0 = reads[idx[i]].first;
            const std::uint64_t len0 = reads[idx[i]].second;
            if (len0 == 0) {
                ++i;
                continue;
            }
            const std::uint64_t from = start0;
            std::uint64_t to = (len0 <= UINT64_MAX - start0) ? (start0 + len0) : UINT64_MAX;
            std::uint64_t order = orders[idx[i]];
            std::size_t j = i + 1;
            for (; j < n; ++j) {
                const std::uint64_t s = reads[idx[j]].first;
                const std::uint64_t l = reads[idx[j]].second;
                if (l == 0) continue;
                const bool withinGap = (s <= to) || (s - to <= mergeGap);
                if (!withinGap) break;
                const std::uint64_t end = (l <= UINT64_MAX - s) ? (s + l) : UINT64_MAX;
                if (end > to) to = end;
                if (orders[idx[j]] < order) order = orders[idx[j]];
            }
            i = j;

            if (to <= from) continue;
            if (cap == 0 || (to - from) <= cap) {
                out.push_back(ArchiveReadRange{ from, to - from, order });
            } else {
                // Split huge contiguous archive spans into bounded 64 KiB-friendly chunks so views stay within window limits.
                std::uint64_t cur = from;
                while (cur < to) {
                    const std::uint64_t rem = to - cur;
                    const std::uint64_t piece = std::min(rem, cap);
                    out.push_back(ArchiveReadRange{ cur, piece, order });
                    cur += piece;
                }
            }
        }
        return out;
    }

    PickResult PickBestList(
        const std::vector<IndexRow>& rows,
        const std::unordered_map<std::wstring, std::pair<int, int>>& saveGrid,
        const std::wstring& base,
        const std::wstring& location)
    {
        PickResult res{};
        long long bestScore = 0;
        const auto sg = saveGrid.find(base);
        for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
            const IndexRow& r = rows[i];
            if (!IsSafeListFilename(r.file)) continue;
            long long score = 0;
            if (!base.empty() && _wcsicmp(r.save.c_str(), base.c_str()) == 0) {
                score = 0;
            } else if (location.empty() || r.location != location) {
                continue;
            } else if (sg != saveGrid.end() && r.hasGrid) {
                const int d = std::max(std::abs(r.gx - sg->second.first), std::abs(r.gy - sg->second.second));
                if (d > 3) continue;
                score = 1 + d;
            } else {
                score = 100;
            }
            if (res.index < 0 || score < bestScore || (score == bestScore && r.when > rows[res.index].when)) {
                res.index = i;
                bestScore = score;
            }
        }
        if (res.index >= 0) {
            wchar_t b[160]{};
            if (bestScore == 0) {
                std::swprintf(b, std::size(b), L"recorded from this save");
            } else if (bestScore < 100) {
                std::swprintf(b, std::size(b), L"same location, %lld cell(s) from where this save was made", bestScore - 1);
            } else {
                std::swprintf(b, std::size(b), L"same location, most recent (this save's cell is not known)");
            }
            res.reason = b;
        }
        return res;
    }

    std::vector<std::wstring> PruneRowsForInsert(
        std::vector<IndexRow>& rows,
        const IndexRow& incoming,
        int maxListsPerLocation)
    {
        std::vector<std::wstring> removedFiles;
        const int cap = std::max(1, maxListsPerLocation);

        for (auto it = rows.begin(); it != rows.end();) {
            const bool samePlace = !incoming.location.empty() &&
                                   it->location == incoming.location &&
                                   it->hasGrid == incoming.hasGrid &&
                                   (!incoming.hasGrid || (it->gx == incoming.gx && it->gy == incoming.gy));
            const bool sameSave = !incoming.save.empty() && _wcsicmp(it->save.c_str(), incoming.save.c_str()) == 0;
            if (samePlace || sameSave) {
                if (IsSafeListFilename(it->file)) removedFiles.push_back(it->file);
                it = rows.erase(it);
            } else {
                ++it;
            }
        }

        for (;;) {
            int count = 0;
            int oldest = -1;
            for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
                if (rows[i].location == incoming.location) {
                    ++count;
                    if (oldest < 0 || rows[i].when < rows[oldest].when) {
                        oldest = i;
                    }
                }
            }
            if (count < cap || oldest < 0) break;
            if (IsSafeListFilename(rows[oldest].file)) removedFiles.push_back(rows[oldest].file);
            rows.erase(rows.begin() + oldest);
        }

        return removedFiles;
    }

    bool LoadIndexFile(const std::wstring& dir, std::vector<IndexRow>& outRows)
    {
        outRows.clear();
        FILE* in = _wfopen((dir + L"\\index.tsv").c_str(), L"r, ccs=UTF-8");
        if (!in) return false;
        std::wstring line;
        while (ReadCompleteWideLine(in, line)) {
            if (line.empty()) continue;
            std::vector<std::wstring> cols;
            std::size_t pos = 0;
            for (;;) {
                const std::size_t tab = line.find(L'\t', pos);
                cols.push_back(line.substr(pos, (tab == std::wstring::npos) ? std::wstring::npos : (tab - pos)));
                if (tab == std::wstring::npos) break;
                pos = tab + 1;
            }
            if (cols.size() < 9) continue;
            if (!IsSafeListFilename(cols[0])) continue;
            IndexRow r{};
            r.file = std::move(cols[0]);
            r.location = std::move(cols[1]);
            r.gx = _wtoi(cols[2].c_str());
            r.gy = _wtoi(cols[3].c_str());
            r.hasGrid = (cols[4] == L"1");
            r.save = std::move(cols[5]);
            r.bytes = std::wcstoull(cols[6].c_str(), nullptr, 10);
            r.count = std::wcstoull(cols[7].c_str(), nullptr, 10);
            r.when = _wtoi64(cols[8].c_str());
            outRows.push_back(std::move(r));
        }
        std::fclose(in);
        return true;
    }

    bool SaveIndexFile(const std::wstring& dir, const std::vector<IndexRow>& rows)
    {
        std::vector<std::wstring> lines;
        lines.reserve(rows.size());
        for (const IndexRow& r : rows) {
            if (!IsSafeListFilename(r.file)) continue;
            wchar_t buf[256]{};
            std::swprintf(buf, std::size(buf), L"\t%d\t%d\t%d\t", r.gx, r.gy, r.hasGrid ? 1 : 0);
            wchar_t tail[128]{};
            std::swprintf(tail, std::size(tail), L"\t%llu\t%llu\t%lld",
                          static_cast<unsigned long long>(r.bytes),
                          static_cast<unsigned long long>(r.count),
                          r.when);
            lines.push_back(SanitizeTsvField(r.file) + L"\t" + SanitizeTsvField(r.location) +
                            buf + SanitizeTsvField(r.save) + tail);
        }
        return WriteWideLinesAtomic(dir + L"\\index.tsv", lines);
    }

    bool LoadSavesFile(const std::wstring& dir, std::unordered_map<std::wstring, std::pair<int, int>>& outSaveGrid)
    {
        outSaveGrid.clear();
        FILE* in = _wfopen((dir + L"\\saves.tsv").c_str(), L"r, ccs=UTF-8");
        if (!in) return false;
        std::wstring line;
        while (ReadCompleteWideLine(in, line)) {
            const std::size_t t1 = line.find(L'\t');
            const std::size_t t2 = (t1 != std::wstring::npos) ? line.find(L'\t', t1 + 1) : std::wstring::npos;
            if (t2 == std::wstring::npos) continue;
            outSaveGrid[line.substr(0, t1)] = { _wtoi(line.c_str() + t1 + 1), _wtoi(line.c_str() + t2 + 1) };
        }
        std::fclose(in);
        return true;
    }

    bool SaveSavesFile(const std::wstring& dir, const std::unordered_map<std::wstring, std::pair<int, int>>& saveGrid)
    {
        std::vector<std::wstring> lines;
        lines.reserve(saveGrid.size());
        for (const auto& kv : saveGrid) {
            wchar_t coords[64]{};
            std::swprintf(coords, std::size(coords), L"\t%d\t%d", kv.second.first, kv.second.second);
            lines.push_back(SanitizeTsvField(kv.first) + coords);
        }
        return WriteWideLinesAtomic(dir + L"\\saves.tsv", lines);
    }

    bool ReadListFile(const std::wstring& listPath, bool includeArchives, std::vector<ListEntry>& outEntries)
    {
        outEntries.clear();
        FILE* in = _wfopen(listPath.c_str(), L"r, ccs=UTF-8");
        if (!in) return false;
        std::wstring line;
        while (ReadCompleteWideLine(in, line)) {
            const std::size_t tab = line.find(L'\t');
            if (tab == std::wstring::npos || tab + 1 >= line.size()) continue;
            std::wstring path = line.substr(tab + 1);
            if (path.empty()) continue;

            if (line[0] == L'@') {
                if (!includeArchives) continue;
                const std::size_t plus = line.find(L'+', 1);
                if (plus == std::wstring::npos || plus >= tab) continue;
                ListEntry e{};
                e.isArchivePart = true;
                e.path = std::move(path);
                e.offset = std::wcstoull(line.c_str() + 1, nullptr, 10);
                e.length = std::wcstoull(line.c_str() + plus + 1, nullptr, 10);
                if (e.length == 0) continue;
                outEntries.push_back(std::move(e));
            } else {
                ListEntry e{};
                e.isArchivePart = false;
                e.path = std::move(path);
                e.size = std::wcstoull(line.c_str(), nullptr, 10);
                outEntries.push_back(std::move(e));
            }
        }
        std::fclose(in);
        return !outEntries.empty();
    }

    bool WriteListFileAtomic(const std::wstring& listPath, const std::vector<std::wstring>& lines)
    {
        return WriteWideLinesAtomic(listPath, lines);
    }
}  // namespace ara
