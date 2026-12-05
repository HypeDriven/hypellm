// Hype suite geometry and the section 5 restore decision.
//
//   hypellm_monitor_suite_tests                 unit properties
//   hypellm_monitor_suite_tests --vectors FILE  the shared reference vectors
//
// With --vectors and no such file the run exits 77, which ctest reports as
// skipped, and says why: the vectors live outside this repository.

#include "hype_suite.hpp"
#include "json.hpp"
#include "window_place.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace hypellm_monitor;
using hypesuite::Rect;

namespace {

int failures = 0;

void check(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

std::string show(Rect r) {
    std::ostringstream out;
    out << '[' << r.left << ", " << r.top << ", " << r.right << ", " << r.bottom << ']';
    return out.str();
}

std::string show(const std::vector<Rect>& rects) {
    std::string out = "[";
    for (const auto& rect : rects) out += (out.size() > 1 ? ", " : "") + show(rect);
    return out + "]";
}

std::optional<Rect> rectOf(const JsonValue* value) {
    if (!value || value->kind != JsonValue::Kind::Array || value->array.size() != 4) return std::nullopt;
    int parts[4]{};
    for (std::size_t i = 0; i < 4; ++i) {
        if (value->array[i].kind != JsonValue::Kind::Number) return std::nullopt;
        parts[i] = static_cast<int>(value->array[i].number);
    }
    return Rect{parts[0], parts[1], parts[2], parts[3]};
}

std::vector<Rect> rectsOf(const JsonValue* value) {
    std::vector<Rect> out;
    if (!value || value->kind != JsonValue::Kind::Array) return out;
    for (const auto& item : value->array) {
        if (auto rect = rectOf(&item)) out.push_back(*rect);
    }
    return out;
}

int runVectors(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        std::cout << "SKIP: no reference vectors at " << path
                  << " (they live beside the suite contract, outside this repository; set HYPE_SUITE_VECTORS to point elsewhere)\n";
        return 77;
    }
    std::stringstream buffer;
    buffer << file.rdbuf();
    const auto doc = parseJson(buffer.str());
    check(doc.has_value(), "the vectors file parses");
    if (!doc) return 1;

    int cases = 0;
    if (const auto* layouts = doc->list("layout")) {
        for (const auto& item : *layouts) {
            const std::string name(item.str("name").value_or("?"));
            const auto area = rectOf(item.get("area"));
            std::vector<hypesuite::Tile> tiles;
            if (const auto* windows = item.list("windows")) {
                for (const auto& window : *windows) {
                    const auto* min = window.list("min");
                    const auto* pref = window.list("pref");
                    if (!min || !pref || min->size() != 2 || pref->size() != 2) continue;
                    tiles.push_back({hypesuite::kindFrom(static_cast<int>(window.num("kind").value_or(1))),
                                     (*min)[0].number, (*min)[1].number, (*pref)[0].number, (*pref)[1].number});
                }
            }
            const auto expect = rectsOf(item.get("expect"));
            const auto got = area ? hypesuite::layout(*area, tiles) : std::vector<Rect>{};
            check(area && got == expect, "layout '" + name + "': expected " + show(expect) + ", got " + show(got));
            ++cases;
        }
    }
    if (const auto* snaps = doc->list("snap")) {
        for (const auto& item : *snaps) {
            const std::string name(item.str("name").value_or("?"));
            const auto rect = rectOf(item.get("rect"));
            const auto work = rectOf(item.get("work"));
            const auto expect = rectOf(item.get("expect"));
            const auto peers = rectsOf(item.get("peers"));
            const int threshold = static_cast<int>(item.num("threshold").value_or(0));
            if (!rect || !work || !expect) {
                check(false, "snap '" + name + "' is malformed");
                continue;
            }
            Rect got{};
            if (item.str("op") == "resize") {
                const auto* edges = item.get("edges");
                hypesuite::Edges which;
                if (edges) {
                    which.left = edges->flag("left", false);
                    which.top = edges->flag("top", false);
                    which.right = edges->flag("right", false);
                    which.bottom = edges->flag("bottom", false);
                }
                got = hypesuite::snapResize(*rect, which, peers, *work, threshold);
            } else {
                got = hypesuite::snapMove(*rect, peers, *work, threshold);
            }
            check(got == *expect, "snap '" + name + "': expected " + show(*expect) + ", got " + show(got));
            ++cases;
        }
    }
    if (const auto* places = doc->list("place")) {
        for (const auto& item : *places) {
            const auto rect = rectOf(item.get("rect"));
            const auto* lparam = item.get("lparam");
            // Exact: the literal is an integer past 2^53, so read the digits.
            const bool exact = lparam && lparam->integer.has_value();
            if (!rect || !exact) {
                check(false, "place vector is malformed");
                continue;
            }
            const std::uint64_t expect = *lparam->integer;
            check(hypesuite::packPlace(*rect) == expect, "place " + show(*rect) + " packs to " + std::to_string(expect) + ", got "
                                                       + std::to_string(hypesuite::packPlace(*rect)));
            check(hypesuite::unpackPlace(expect) == *rect, "place " + std::to_string(expect) + " unpacks to " + show(*rect));
            ++cases;
        }
    }
    check(cases > 0, "the vectors file holds at least one case");
    std::cout << cases << " reference vectors checked\n";
    return failures == 0 ? 0 : 1;
}

hypesuite::Monitor screen(std::wstring device, Rect bounds, double scale, bool primary = false) {
    return {std::move(device), bounds, Rect{bounds.left, bounds.top, bounds.right, bounds.bottom - 40}, scale, primary};
}

// The monitor's own glue around the module: what it restores from, and how
// its content-height window answers a layout pass.
void unitTests() {
    const std::vector<hypesuite::Monitor> screens{
        screen(L"\\\\.\\DISPLAY1", {0, 0, 1920, 1080}, 1.0, true),
        screen(L"\\\\.\\DISPLAY2", {1920, 0, 1920 + 3840, 2160}, 1.5),
        screen(L"\\\\.\\DISPLAY3", {-2560, 0, 0, 1440}, 1.25),
    };

    // A frame saved through the module returns to the same place on its monitor.
    {
        const auto saved = hypesuite::saveFrame(Rect{2000, 150, 2375, 600}, screens);
        StoredPlacement stored;
        stored.frame = hypesuite::formatFrame(saved);
        stored.legacyX = 5;
        stored.legacyY = 5;
        check(startupFrame(stored, screens) == Rect{2000, 150, 2375, 600}, "a saved frame wins over the legacy X/Y and restores on its monitor");
    }
    // Values written before the suite contract are physical px. On a 150%
    // monitor they must not be multiplied by 1.5 - that would throw the window
    // off the right of the desktop.
    {
        StoredPlacement legacy;
        legacy.legacyX = 3000;
        legacy.legacyY = 400;
        legacy.legacyWidth = 300;
        const Rect got = startupFrame(legacy, screens);
        check(got == Rect{3000, 400, 3300, 400 + kMonitorDefaultHeight}, "a legacy X/Y/width is restored as physical px, got " + show(got));
        StoredPlacement noWidth;
        noWidth.legacyX = -1000;
        noWidth.legacyY = 100;
        check(startupFrame(noWidth, screens) == Rect{-1000, 100, -1000 + kMonitorDefaultWidth, 100 + kMonitorDefaultHeight},
              "a legacy X/Y with no width, on a monitor left of the primary, keeps its place");
        StoredPlacement narrow = noWidth;
        narrow.legacyWidth = 20;
        check(startupFrame(narrow, screens).width() == hypesuite::roundAway(kMonitorMinWidth * 1.25),
              "a legacy width under the minimum is raised to it at its monitor's scale");
        StoredPlacement lost;
        lost.legacyX = 40000;
        lost.legacyY = 400;
        const Rect back = startupFrame(lost, screens);
        check(hypesuite::centerOnAnyMonitor(back, screens) && back.left >= 0 && back.right <= 1920,
              "a legacy position on a monitor that is gone comes back to the primary work area, got " + show(back));
        // A collapsed saved frame (a bad Place once saved one) opens at the
        // minimum on its monitor's scale, not as a 1 px window.
        StoredPlacement collapsed;
        collapsed.frame = L"-1800,420,1,1,\\\\.\\DISPLAY3";
        const Rect opened = startupFrame(collapsed, screens);
        check(opened.width() >= hypesuite::roundAway(kMonitorMinWidth * 1.25) && opened.height() >= hypesuite::roundAway(kMonitorMinHeight * 1.25),
              "a collapsed saved frame opens at the minimum, got " + show(opened));
        check(atLeastMinimum(Rect{100, -50, 100, -50}, 1.5) == Rect{100, -50, 310, 10},
              "a zero-size Place is raised to the minimum at its scale, top-left kept");
        check(atLeastMinimum(Rect{0, 0, 400, 525}, 1.25) == Rect{0, 0, 400, 525}, "a frame above the minimum is left alone");
        check(scaleFor(Rect{-1000, 100, -900, 200}, screens) == 1.25 && scaleFor(Rect{9000, 0, 9100, 10}, screens) == 1.0,
              "the scale is the centre's monitor's, else the primary's");
        StoredPlacement onlyX;
        onlyX.legacyX = 3000;
        check(startupFrame(onlyX, screens) == Rect{kMonitorDefaultX, kMonitorDefaultY, kMonitorDefaultX + kMonitorDefaultWidth,
                                                   kMonitorDefaultY + kMonitorDefaultHeight},
              "half a legacy position is no position");
    }
    {
        StoredPlacement garbage;
        garbage.frame = L"not a frame";
        garbage.legacyX = 100;
        garbage.legacyY = 200;
        check(startupFrame(garbage, screens).left == 100, "an unreadable saved frame falls back to the legacy values");
        check(startupFrame({}, screens) == Rect{30, 30, 30 + kMonitorDefaultWidth, 30 + kMonitorDefaultHeight},
              "with nothing saved the monitor opens at the default on the primary");
    }

    // Content height (section 5's last rule). The adversarial case is the
    // one a tile creates: a Place gives the window a height one pixel off its
    // content, and the next poll - same content - must not pull it back.
    {
        const Rect work{0, 0, 1920, 1040};
        int applied = -1;
        Rect frame{100, 200, 400, 260};
        frame = contentFrame(frame, 120, applied, 1.5, work, HeightRule::Follow);
        check(frame == Rect{100, 200, 400, 380} && applied == 120, "the first pass sizes the window to its content at its scale");
        const Rect placed{0, 0, 300, 181};
        frame = contentFrame(placed, 120, applied, 1.5, work, HeightRule::Keep);
        check(frame == placed, "a Place keeps the height it gave");
        frame = contentFrame(frame, 120, applied, 1.5, work, HeightRule::Follow);
        check(frame == placed, "unchanged content does not undo a tile's height");
        frame = contentFrame(frame, 150, applied, 1.5, work, HeightRule::Follow);
        check(frame == Rect{0, 0, 300, 225}, "changed content changes the height and keeps the top-left edge");
        frame = contentFrame(frame, 150, applied, 2.0, work, HeightRule::Force);
        check(frame == Rect{0, 0, 300, 300}, "a scale change re-derives the height even for the same content");
        frame = contentFrame(frame, 5000, applied, 1.0, work, HeightRule::Follow);
        check(frame == Rect{0, 0, 300, 1040}, "content taller than the work area is held to it and scrolls");
        // A poll during a drag must not mark new content as applied: the drag
        // puts its own height back, and the window would keep the stale one.
        int deferApplied = 150;
        const Rect dragged{50, 60, 350, 285};
        check(contentFrame(dragged, 180, deferApplied, 1.5, work, HeightRule::Defer) == dragged && deferApplied == 150,
              "a deferred pass leaves the frame and the applied content alone");
        check(contentFrame(dragged, 180, deferApplied, 1.5, work, HeightRule::Follow) == Rect{50, 60, 350, 330},
              "the pass after the drag takes up the content that changed during it");
        int keepApplied = 10;
        (void)contentFrame(frame, 77, keepApplied, 1.0, work, HeightRule::Keep);
        check(keepApplied == 77, "a kept height still records the content it was kept for");
    }

    // The vectors never round a negative half, so half-away-from-zero is
    // pinned here: half-up would put a tile on a monitor left of the primary
    // one pixel off its neighbour.
    check(hypesuite::roundAway(2.5) == 3 && hypesuite::roundAway(-2.5) == -3 && hypesuite::roundAway(-2.4) == -2,
          "round is half away from zero, both signs");

    check(kMonitorRank == 200, "the floating monitor is HypeLLM Monitor's main window: rank 200");
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--vectors") {
        const int result = runVectors(argv[2]);
        if (result == 0) std::cout << "suite vectors passed\n";
        return result;
    }
    unitTests();
    if (failures == 0) std::cout << "suite tests passed\n";
    return failures == 0 ? 0 : 1;
}
