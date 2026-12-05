#include "hype_suite.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <memory>

#ifdef _WIN32
#include <commctrl.h>
#include <dwmapi.h>
#endif

namespace hypesuite {
namespace {

bool spansMeet(int a0, int a1, int b0, int b1, int slack) {
    return a0 < b1 + slack && b0 < a1 + slack;
}

int closest(const std::vector<int>& candidates, int threshold) {
    std::optional<int> best;
    for (const int delta : candidates) {
        if (std::abs(delta) <= threshold && (!best || std::abs(delta) < std::abs(*best))) best = delta;
    }
    return best.value_or(0);
}

// Every split of n ordered items into c non-empty runs, larger first runs first.
std::vector<std::vector<std::size_t>> splits(std::size_t n, std::size_t c) {
    if (c == 1) return {{n}};
    std::vector<std::vector<std::size_t>> out;
    for (std::size_t first = n - (c - 1); first >= 1; --first) {
        for (auto& rest : splits(n - first, c - 1)) {
            rest.insert(rest.begin(), first);
            out.push_back(std::move(rest));
        }
    }
    return out;
}

struct Placed {
    double score{0};
    std::vector<Rect> rects;
};

std::optional<Placed> placeColumns(Rect area, std::span<const Tile> tiles, const std::vector<std::size_t>& sizes) {
    const double w = area.width();
    const double h = area.height();
    std::vector<std::span<const Tile>> groups;
    std::size_t start = 0;
    for (const auto size : sizes) {
        groups.push_back(tiles.subspan(start, size));
        start += size;
    }
    std::vector<double> weights;
    double total = 0;
    for (const auto& group : groups) {
        double weight = 0;
        for (const auto& tile : group) weight = std::max(weight, tile.prefWidth);
        weight = std::max(weight, 1.0);
        weights.push_back(weight);
        total += weight;
    }
    Placed placed;
    double covered = 0;
    double sum = 0;
    int left = area.left;
    for (std::size_t column = 0; column < groups.size(); ++column) {
        const auto& group = groups[column];
        sum += weights[column];
        const int right = area.left + roundAway(w * sum / total);
        const double col = right - left;
        double minWidth = 0;
        double content = 0;
        double freeMin = 0;
        double freePref = 0;
        double aspect = 0;
        const auto natural = [&](const Tile& tile) { return col * tile.prefHeight / std::max(tile.prefWidth, 1.0); };
        for (const auto& tile : group) {
            minWidth = std::max(minWidth, tile.minWidth);
            if (tile.kind == Kind::Content) content += tile.prefHeight;
            if (tile.kind == Kind::Free) {
                freeMin += tile.minHeight;
                freePref += std::max(tile.prefHeight, 1.0);
            }
            if (tile.kind == Kind::Aspect) aspect += natural(tile);
        }
        if (col < minWidth) return std::nullopt;
        const double avail = h - content - freeMin;
        if (avail < 0) return std::nullopt;
        const double scale = aspect > avail ? avail / aspect : 1.0;
        const double spare = aspect > avail ? 0.0 : avail - aspect;
        double acc = 0;
        int top = area.top;
        for (const auto& tile : group) {
            switch (tile.kind) {
            case Kind::Content: acc += tile.prefHeight; break;
            case Kind::Aspect: acc += natural(tile) * scale; break;
            case Kind::Free: acc += tile.minHeight + spare * std::max(tile.prefHeight, 1.0) / freePref; break;
            }
            const int bottom = area.top + roundAway(acc);
            const int height = bottom - top;
            int width = right - left;
            if (tile.kind == Kind::Aspect) {
                width = std::min(width, roundAway(height * tile.prefWidth / std::max(tile.prefHeight, 1.0)));
                if (width < tile.minWidth || height < tile.minHeight) return std::nullopt;
            }
            covered += static_cast<double>(width) * static_cast<double>(height);
            placed.rects.push_back(Rect{left, top, left + width, bottom});
            top = bottom;
        }
        left = right;
    }
    placed.score = covered / (w * h);
    return placed;
}

bool contains(Rect rect, int x, int y) {
    return x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom;
}

Rect scaled(const SavedFrame& frame, double scale) {
    const int left = roundAway(frame.left * scale);
    const int top = roundAway(frame.top * scale);
    return Rect{left, top, left + roundAway(frame.width * scale), top + roundAway(frame.height * scale)};
}

bool centerIn(Rect frame, Rect bounds) {
    return contains(bounds, frame.left + frame.width() / 2, frame.top + frame.height() / 2);
}

// Keeps the edge opposite the dragged one when a size is forced.
void setWidth(Rect& rect, int width, const Edges& edges) {
    if (edges.left && !edges.right) rect.left = rect.right - width;
    else rect.right = rect.left + width;
}

void setHeight(Rect& rect, int height, const Edges& edges) {
    if (edges.top && !edges.bottom) rect.top = rect.bottom - height;
    else rect.bottom = rect.top + height;
}

} // namespace

std::uint32_t blend(std::uint32_t over, std::uint32_t top, double amount) {
    std::uint32_t out = 0;
    for (int shift = 0; shift <= 16; shift += 8) {
        const double a = (over >> shift) & 0xff;
        const double b = (top >> shift) & 0xff;
        const int channel = std::clamp(roundAway(a + (b - a) * amount), 0, 255);
        out |= static_cast<std::uint32_t>(channel) << shift;
    }
    return out;
}

Kind kindFrom(int value) {
    if (value == 2) return Kind::Aspect;
    if (value == 3) return Kind::Content;
    return Kind::Free;
}

int roundAway(double value) {
    return static_cast<int>(std::round(value));
}

Rect snapMove(Rect rect, std::span<const Rect> peers, Rect work, int threshold) {
    std::vector<int> xs;
    std::vector<int> ys;
    for (const auto& peer : peers) {
        if (spansMeet(rect.top, rect.bottom, peer.top, peer.bottom, threshold)) {
            xs.insert(xs.end(), {peer.right - rect.left, peer.left - rect.left, peer.left - rect.right, peer.right - rect.right});
        }
        if (spansMeet(rect.left, rect.right, peer.left, peer.right, threshold)) {
            ys.insert(ys.end(), {peer.bottom - rect.top, peer.top - rect.top, peer.top - rect.bottom, peer.bottom - rect.bottom});
        }
    }
    xs.insert(xs.end(), {work.left - rect.left, work.right - rect.right});
    ys.insert(ys.end(), {work.top - rect.top, work.bottom - rect.bottom});
    const int dx = closest(xs, threshold);
    const int dy = closest(ys, threshold);
    return Rect{rect.left + dx, rect.top + dy, rect.right + dx, rect.bottom + dy};
}

Rect snapResize(Rect rect, Edges edges, std::span<const Rect> peers, Rect work, int threshold) {
    std::vector<int> nearX;
    std::vector<int> nearY;
    for (const auto& peer : peers) {
        if (spansMeet(rect.top, rect.bottom, peer.top, peer.bottom, threshold)) nearX.insert(nearX.end(), {peer.left, peer.right});
    }
    nearX.insert(nearX.end(), {work.left, work.right});
    for (const auto& peer : peers) {
        if (spansMeet(rect.left, rect.right, peer.left, peer.right, threshold)) nearY.insert(nearY.end(), {peer.top, peer.bottom});
    }
    nearY.insert(nearY.end(), {work.top, work.bottom});
    const auto offsets = [](const std::vector<int>& lines, int from) {
        std::vector<int> out;
        out.reserve(lines.size());
        for (const int at : lines) out.push_back(at - from);
        return out;
    };
    Rect out = rect;
    if (edges.left) out.left += closest(offsets(nearX, rect.left), threshold);
    if (edges.right) out.right += closest(offsets(nearX, rect.right), threshold);
    if (edges.top) out.top += closest(offsets(nearY, rect.top), threshold);
    if (edges.bottom) out.bottom += closest(offsets(nearY, rect.bottom), threshold);
    return out;
}

std::vector<Rect> layout(Rect area, std::span<const Tile> tiles) {
    const std::size_t n = tiles.size();
    if (n == 0 || area.right <= area.left || area.bottom <= area.top) return {};
    std::optional<Placed> best;
    for (std::size_t c = 1; c <= n; ++c) {
        for (const auto& sizes : splits(n, c)) {
            auto placed = placeColumns(area, tiles, sizes);
            if (placed && (!best || placed->score > best->score + 1e-9)) best = std::move(placed);
        }
    }
    if (best) return std::move(best->rects);
    std::vector<Rect> rects;
    const double w = area.width();
    for (std::size_t j = 0; j < n; ++j) {
        rects.push_back(Rect{area.left + roundAway(w * static_cast<double>(j) / static_cast<double>(n)), area.top,
                             area.left + roundAway(w * static_cast<double>(j + 1) / static_cast<double>(n)), area.bottom});
    }
    return rects;
}

std::uint64_t packPlace(Rect frame) {
    const auto left = static_cast<std::uint64_t>(static_cast<std::uint16_t>(static_cast<std::int16_t>(frame.left)));
    const auto top = static_cast<std::uint64_t>(static_cast<std::uint16_t>(static_cast<std::int16_t>(frame.top)));
    const auto width = static_cast<std::uint64_t>(std::clamp(frame.width(), 0, 0xFFFF));
    const auto height = static_cast<std::uint64_t>(std::clamp(frame.height(), 0, 0xFFFF));
    return left | top << 16 | width << 32 | height << 48;
}

Rect unpackPlace(std::uint64_t value) {
    const int left = static_cast<std::int16_t>(static_cast<std::uint16_t>(value & 0xFFFF));
    const int top = static_cast<std::int16_t>(static_cast<std::uint16_t>(value >> 16 & 0xFFFF));
    const int width = static_cast<int>(value >> 32 & 0xFFFF);
    const int height = static_cast<int>(value >> 48 & 0xFFFF);
    return Rect{left, top, left + width, top + height};
}

Rect dragFrame(Rect start, Edges edges, int dx, int dy, const Sizing& sizing, std::span<const Rect> peers, Rect work,
               int threshold, bool snap) {
    if (!edges.any()) {
        const Rect moved{start.left + dx, start.top + dy, start.right + dx, start.bottom + dy};
        return snap ? snapMove(moved, peers, work, threshold) : moved;
    }
    Edges used = edges;
    if (sizing.kind == Kind::Content) used.top = used.bottom = false;
    const bool horizontal = used.left || used.right;
    const bool vertical = used.top || used.bottom;
    if (!horizontal && !vertical) return start;
    const int minWidth = std::max(1, sizing.minWidth);
    const int minHeight = std::max(1, sizing.minHeight);
    Rect rect = start;
    if (used.left) rect.left += dx;
    if (used.right) rect.right += dx;
    if (used.top) rect.top += dy;
    if (used.bottom) rect.bottom += dy;

    if (sizing.kind != Kind::Aspect) {
        if (rect.width() < minWidth) setWidth(rect, minWidth, used);
        if (rect.height() < minHeight) setHeight(rect, minHeight, used);
        if (!snap) return rect;
        const Rect snapped = snapResize(rect, used, peers, work, threshold);
        return snapped.width() >= minWidth && snapped.height() >= minHeight ? snapped : rect;
    }

    const double ratio = std::max(sizing.prefHeight, 1.0) / std::max(sizing.prefWidth, 1.0);
    // The dimension the cursor moved further, in width units, drives the other.
    const bool byWidth = horizontal && (!vertical || std::abs(dx) >= std::abs(dy) / ratio);
    const auto derive = [&](Rect& r) {
        if (byWidth) {
            const int width = std::max({r.width(), minWidth, roundAway(minHeight / ratio)});
            setWidth(r, width, used);
            setHeight(r, std::max(1, roundAway(width * ratio)), used);
        } else {
            const int height = std::max({r.height(), minHeight, roundAway(minWidth * ratio)});
            setHeight(r, height, used);
            setWidth(r, std::max(1, roundAway(height / ratio)), used);
        }
    };
    derive(rect);
    if (!snap) return rect;
    const Edges drive = byWidth ? Edges{used.left, false, used.right, false} : Edges{false, used.top, false, used.bottom};
    Rect snapped = snapResize(rect, drive, peers, work, threshold);
    if (snapped == rect) return rect;
    derive(snapped);
    return snapped;
}

namespace {

// Fixed 3 decimals without trailing zeros, whatever the C locale says a decimal point is.
std::wstring decimal(double value) {
    char buffer[64]{};
    const auto [end, error] = std::to_chars(buffer, buffer + sizeof(buffer), value, std::chars_format::fixed, 3);
    if (error != std::errc{}) return L"0";
    std::string text(buffer, end);
    if (text.find('.') != std::string::npos) {
        while (text.back() == '0') text.pop_back();
        if (text.back() == '.') text.pop_back();
    }
    if (text == "-0") text = "0";
    return std::wstring(text.begin(), text.end());
}

} // namespace

std::wstring formatFrame(const SavedFrame& frame) {
    return decimal(frame.left) + L"," + decimal(frame.top) + L"," + decimal(frame.width) + L"," + decimal(frame.height) + L"," +
           frame.device;
}

std::optional<SavedFrame> parseFrame(std::wstring_view text) {
    double numbers[4]{};
    for (double& number : numbers) {
        const auto comma = text.find(L',');
        if (comma == std::wstring_view::npos || comma == 0 || comma > 24) return std::nullopt;
        std::string part;
        for (const wchar_t ch : text.substr(0, comma)) {
            if (ch > 0x7f) return std::nullopt;
            part.push_back(static_cast<char>(ch));
        }
        const auto [end, error] = std::from_chars(part.data(), part.data() + part.size(), number);
        if (error != std::errc{} || end != part.data() + part.size() || !std::isfinite(number)) return std::nullopt;
        text.remove_prefix(comma + 1);
    }
    if (numbers[2] <= 0 || numbers[3] <= 0) return std::nullopt;
    return SavedFrame{numbers[0], numbers[1], numbers[2], numbers[3], std::wstring(text)};
}

SavedFrame saveFrame(Rect frame, std::span<const Monitor> monitors) {
    const Monitor* on = nullptr;
    long long nearest = 0;
    const int cx = frame.left + frame.width() / 2;
    const int cy = frame.top + frame.height() / 2;
    for (const auto& monitor : monitors) {
        if (contains(monitor.bounds, cx, cy)) {
            on = &monitor;
            break;
        }
        const long long ox = cx < monitor.bounds.left ? monitor.bounds.left - cx : cx >= monitor.bounds.right ? cx - monitor.bounds.right + 1 : 0;
        const long long oy = cy < monitor.bounds.top ? monitor.bounds.top - cy : cy >= monitor.bounds.bottom ? cy - monitor.bounds.bottom + 1 : 0;
        const long long distance = ox * ox + oy * oy;
        if (!on || distance < nearest) {
            on = &monitor;
            nearest = distance;
        }
    }
    const double scale = on && on->scale > 0 ? on->scale : 1.0;
    // Three decimals, as saved, so what is restored is exactly what was saved.
    const auto logical = [&](int value) { return std::round(value / scale * 1000.0) / 1000.0; };
    return SavedFrame{logical(frame.left), logical(frame.top), logical(std::max(1, frame.width())), logical(std::max(1, frame.height())),
                      on ? on->device : std::wstring{}};
}

Rect restoreFrame(const SavedFrame& frame, std::span<const Monitor> monitors) {
    for (const auto& monitor : monitors) {
        if (monitor.device != frame.device) continue;
        const Rect rect = scaled(frame, monitor.scale);
        if (centerIn(rect, monitor.bounds)) return rect;
    }
    for (const auto& monitor : monitors) {
        const Rect rect = scaled(frame, monitor.scale);
        if (centerIn(rect, monitor.bounds)) return rect;
    }
    if (monitors.empty()) return scaled(frame, 1.0);
    const auto primary = std::ranges::find_if(monitors, &Monitor::primary);
    const Monitor& target = primary != monitors.end() ? *primary : monitors.front();
    const int width = std::min(roundAway(frame.width * target.scale), target.work.width());
    const int height = std::min(roundAway(frame.height * target.scale), target.work.height());
    const int left = target.work.left + (target.work.width() - width) / 2;
    const int top = target.work.top + (target.work.height() - height) / 2;
    return Rect{left, top, left + width, top + height};
}

bool centerOnAnyMonitor(Rect frame, std::span<const Monitor> monitors) {
    return std::ranges::any_of(monitors, [&](const Monitor& monitor) { return centerIn(frame, monitor.bounds); });
}

#ifdef _WIN32

static_assert(sizeof(LPARAM) == 8, "HypeSuite.v1.Place packs a 64-bit lParam");

namespace {

constexpr wchar_t kPropApp[] = L"HypeSuite.v1";
constexpr wchar_t kPropRank[] = L"HypeSuite.Rank";
constexpr wchar_t kPropKind[] = L"HypeSuite.Kind";
constexpr wchar_t kPropMin[] = L"HypeSuite.Min";
constexpr wchar_t kPropPref[] = L"HypeSuite.Pref";

// Numbers from dwmapi.h that older SDK headers lack.
constexpr DWORD kDwmExtendedFrameBounds = 9;
constexpr DWORD kDwmCloaked = 14;
constexpr DWORD kDwmWindowCornerPreference = 33;
constexpr DWORD kDwmBorderColor = 34;
constexpr int kDwmCornerDoNotRound = 1;

HANDLE propValue(std::uint32_t value) {
    return reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(value));
}

std::uint32_t readProp(HWND window, const wchar_t* name) {
    return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(GetPropW(window, name)));
}

std::uint32_t packSize(int width, int height) {
    return static_cast<std::uint32_t>(MAKELONG(static_cast<WORD>(std::clamp(width, 0, 0xFFFF)), static_cast<WORD>(std::clamp(height, 0, 0xFFFF))));
}

Rect fromRect(const RECT& rect) {
    return Rect{static_cast<int>(rect.left), static_cast<int>(rect.top), static_cast<int>(rect.right), static_cast<int>(rect.bottom)};
}

template <typename Function>
Function systemFunction(const wchar_t* module, const char* name) {
    HMODULE handle = GetModuleHandleW(module);
    if (!handle) handle = LoadLibraryExW(module, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    return handle ? reinterpret_cast<Function>(reinterpret_cast<void*>(GetProcAddress(handle, name))) : nullptr;
}

double screenScale() {
    HDC screen = GetDC(nullptr);
    const int dpi = screen ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
    if (screen) ReleaseDC(nullptr, screen);
    return dpi > 0 ? dpi / 96.0 : 1.0;
}

} // namespace

COLORREF colorRef(std::uint32_t rgb) {
    return RGB((rgb >> 16) & 0xff, (rgb >> 8) & 0xff, rgb & 0xff);
}

void setProperties(HWND window, const WindowRole& role) {
    SetPropW(window, kPropApp, propValue(static_cast<std::uint32_t>(role.app)));
    SetPropW(window, kPropRank, propValue(static_cast<std::uint32_t>(role.rank)));
    SetPropW(window, kPropKind, propValue(static_cast<std::uint32_t>(role.kind)));
    SetPropW(window, kPropMin, propValue(packSize(role.minWidth, role.minHeight)));
    SetPropW(window, kPropPref, propValue(packSize(role.prefWidth, role.prefHeight)));
}

void setPreferred(HWND window, int prefWidth, int prefHeight) {
    SetPropW(window, kPropPref, propValue(packSize(prefWidth, prefHeight)));
}

void removeProperties(HWND window) {
    for (const auto* name : {kPropApp, kPropRank, kPropKind, kPropMin, kPropPref}) RemovePropW(window, name);
}

double monitorScale(HMONITOR monitor) {
    using GetDpiForMonitorFunction = HRESULT(WINAPI*)(HMONITOR, int, UINT*, UINT*);
    static const auto getDpi = systemFunction<GetDpiForMonitorFunction>(L"shcore.dll", "GetDpiForMonitor");
    UINT x = 0;
    UINT y = 0;
    if (getDpi && monitor && SUCCEEDED(getDpi(monitor, 0, &x, &y)) && x > 0) return x / 96.0;
    return screenScale();
}

double windowScale(HWND window) {
    using GetDpiForWindowFunction = UINT(WINAPI*)(HWND);
    static const auto getDpi = systemFunction<GetDpiForWindowFunction>(L"user32.dll", "GetDpiForWindow");
    if (getDpi && window) {
        if (const UINT dpi = getDpi(window); dpi > 0) return dpi / 96.0;
    }
    return monitorScale(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST));
}

std::vector<Monitor> monitors() {
    std::vector<Monitor> list;
    EnumDisplayMonitors(nullptr, nullptr, [](HMONITOR handle, HDC, LPRECT, LPARAM data) -> BOOL {
        MONITORINFOEXW info{};
        info.cbSize = sizeof(info);
        if (GetMonitorInfoW(handle, &info)) {
            reinterpret_cast<std::vector<Monitor>*>(data)->push_back(Monitor{
                info.szDevice, fromRect(info.rcMonitor), fromRect(info.rcWork), monitorScale(handle), (info.dwFlags & MONITORINFOF_PRIMARY) != 0});
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&list));
    return list;
}

Rect visibleFrame(HWND window) {
    RECT rect{};
    if (SUCCEEDED(DwmGetWindowAttribute(window, kDwmExtendedFrameBounds, &rect, sizeof(rect))) && rect.right > rect.left) {
        return fromRect(rect);
    }
    GetWindowRect(window, &rect);
    return fromRect(rect);
}

Rect windowRectForFrame(HWND window, Rect frame) {
    RECT rect{};
    GetWindowRect(window, &rect);
    const Rect outer = fromRect(rect);
    const Rect visible = visibleFrame(window);
    return Rect{frame.left - (visible.left - outer.left), frame.top - (visible.top - outer.top),
                frame.right + (outer.right - visible.right), frame.bottom + (outer.bottom - visible.bottom)};
}

std::vector<Peer> peers() {
    std::vector<Peer> list;
    EnumWindows([](HWND window, LPARAM data) -> BOOL {
        if (!IsWindowVisible(window) || IsIconic(window) || readProp(window, kPropApp) == 0) return TRUE;
        BOOL cloaked = FALSE;
        if (SUCCEEDED(DwmGetWindowAttribute(window, kDwmCloaked, &cloaked, sizeof(cloaked))) && cloaked) return TRUE;
        const auto minimum = readProp(window, kPropMin);
        const auto preferred = readProp(window, kPropPref);
        reinterpret_cast<std::vector<Peer>*>(data)->push_back(Peer{
            window, static_cast<int>(readProp(window, kPropRank)), kindFrom(static_cast<int>(readProp(window, kPropKind))),
            LOWORD(minimum), HIWORD(minimum), LOWORD(preferred), HIWORD(preferred), visibleFrame(window)});
        return TRUE;
    }, reinterpret_cast<LPARAM>(&list));
    std::ranges::sort(list, [](const Peer& a, const Peer& b) {
        if (a.rank != b.rank) return a.rank < b.rank;
        return reinterpret_cast<std::uintptr_t>(a.window) < reinterpret_cast<std::uintptr_t>(b.window);
    });
    return list;
}

UINT placeMessage() {
    static const UINT message = RegisterWindowMessageW(L"HypeSuite.v1.Place");
    return message;
}

void allowPlace(HWND window) {
    ChangeWindowMessageFilterEx(window, placeMessage(), MSGFLT_ALLOW, nullptr);
}

void applyPlace(HWND window, LPARAM lParam) {
    const Rect rect = windowRectForFrame(window, unpackPlace(static_cast<std::uint64_t>(lParam)));
    SetWindowPos(window, nullptr, rect.left, rect.top, rect.width(), rect.height(), SWP_NOZORDER | SWP_NOACTIVATE);
}

void autoTile(POINT screenPoint) {
    HMONITOR monitor = MonitorFromPoint(screenPoint, MONITOR_DEFAULTTONEAREST);
    MONITORINFO info{};
    info.cbSize = sizeof(info);
    if (!GetMonitorInfoW(monitor, &info)) return;
    const double scale = monitorScale(monitor);
    const auto list = peers();
    std::vector<Tile> tiles;
    tiles.reserve(list.size());
    for (const auto& peer : list) {
        tiles.push_back(Tile{peer.kind, peer.minWidth * scale, peer.minHeight * scale, peer.prefWidth * scale, peer.prefHeight * scale});
    }
    const auto rects = layout(fromRect(info.rcWork), tiles);
    for (std::size_t i = 0; i < rects.size() && i < list.size(); ++i) {
        PostMessageW(list[i].window, placeMessage(), 0, static_cast<LPARAM>(packPlace(rects[i])));
    }
}

void squareCorners(HWND window) {
    const int preference = kDwmCornerDoNotRound;
    DwmSetWindowAttribute(window, kDwmWindowCornerPreference, &preference, sizeof(preference));
    SetWindowRgn(window, nullptr, TRUE);
}

void applyOpacity(HWND window) {
    SetWindowLongPtrW(window, GWL_EXSTYLE, GetWindowLongPtrW(window, GWL_EXSTYLE) | WS_EX_LAYERED);
    SetLayeredWindowAttributes(window, 0, static_cast<BYTE>(roundAway(255 * kOpacity)), LWA_ALPHA);
}

void drawBorder(HDC dc, const RECT& client, double scale) {
    const int thickness = std::max(1, roundAway(scale));
    HBRUSH brush = CreateSolidBrush(colorRef(color::line));
    const RECT sides[] = {
        {client.left, client.top, client.right, client.top + thickness},
        {client.left, client.bottom - thickness, client.right, client.bottom},
        {client.left, client.top, client.left + thickness, client.bottom},
        {client.right - thickness, client.top, client.right, client.bottom},
    };
    for (const auto& side : sides) FillRect(dc, &side, brush);
    DeleteObject(brush);
}

Edges edgesAt(HWND window, POINT client) {
    RECT rect{};
    GetClientRect(window, &rect);
    const int edge = std::max(1, roundAway(kResizeEdgePx * windowScale(window)));
    if (client.x < rect.left || client.y < rect.top || client.x >= rect.right || client.y >= rect.bottom) return {};
    const bool content = kindFrom(static_cast<int>(readProp(window, kPropKind))) == Kind::Content;
    return Edges{client.x < rect.left + edge, !content && client.y < rect.top + edge, client.x >= rect.right - edge,
                 !content && client.y >= rect.bottom - edge};
}

LPCWSTR cursorFor(Edges edges) {
    // IDC_SIZENWSE, IDC_SIZENESW, IDC_SIZEWE, and IDC_SIZENS, wide whatever the build's character set.
    if ((edges.left && edges.top) || (edges.right && edges.bottom)) return MAKEINTRESOURCEW(32642);
    if ((edges.right && edges.top) || (edges.left && edges.bottom)) return MAKEINTRESOURCEW(32643);
    if (edges.left || edges.right) return MAKEINTRESOURCEW(32644);
    if (edges.top || edges.bottom) return MAKEINTRESOURCEW(32645);
    return nullptr;
}

void Drag::begin(HWND window, POINT screen, Edges edges) {
    window_ = window;
    active_ = true;
    moved_ = false;
    edges_ = edges;
    start_ = screen;
    startFrame_ = visibleFrame(window);
    SetCapture(window);
}

std::optional<RECT> Drag::step(POINT screen, const Sizing& sizing, int slop) {
    if (!active_) return std::nullopt;
    const int dx = static_cast<int>(screen.x - start_.x);
    const int dy = static_cast<int>(screen.y - start_.y);
    if (!moved_ && std::abs(dx) <= slop && std::abs(dy) <= slop) return std::nullopt;
    moved_ = true;
    std::vector<Rect> others;
    for (const auto& peer : peers()) {
        if (peer.window != window_) others.push_back(peer.frame);
    }
    const bool snap = (GetKeyState(VK_SHIFT) & 0x8000) == 0;
    const Rect loose = dragFrame(startFrame_, edges_, dx, dy, sizing, {}, {}, 0, false);
    const RECT looseRect{loose.left, loose.top, loose.right, loose.bottom};
    MONITORINFO info{};
    info.cbSize = sizeof(info);
    GetMonitorInfoW(MonitorFromRect(&looseRect, MONITOR_DEFAULTTONEAREST), &info);
    const int threshold = roundAway(kSnapLogicalPx * windowScale(window_));
    const Rect frame = dragFrame(startFrame_, edges_, dx, dy, sizing, others, fromRect(info.rcWork), threshold, snap);
    const Rect rect = windowRectForFrame(window_, frame);
    return RECT{rect.left, rect.top, rect.right, rect.bottom};
}

bool Drag::end() {
    const bool moved = moved_;
    const bool wasActive = active_;
    active_ = false;
    moved_ = false;
    if (wasActive && GetCapture() == window_) ReleaseCapture();
    return wasActive && moved;
}

// Dark context menus.
namespace {

constexpr std::uint32_t kItemMagic = 0x48535549;
constexpr UINT_PTR kOwnerSubclass = 0x48535549;
constexpr UINT_PTR kMenuSubclass = 0x4853554A;

struct MenuItem {
    std::uint32_t magic{kItemMagic};
    std::wstring text;
    bool separator{false};
    bool submenu{false};
};

struct Restore {
    HMENU menu{};
    UINT position{0};
    UINT type{0};
    ULONG_PTR data{0};
};

struct MenuState {
    double scale{1};
    HFONT font{};
    HBRUSH surface{};
    std::vector<std::unique_ptr<MenuItem>> items;
    std::vector<Restore> restores;
    std::vector<std::pair<HMENU, MENUINFO>> menuInfos;
    HHOOK hook{};
};

thread_local MenuState* currentMenu = nullptr;

int menuPx(double value) {
    const double scale = currentMenu ? currentMenu->scale : 1.0;
    return std::max(1, roundAway(value * scale));
}

void convertMenu(HMENU menu, MenuState& state) {
    MENUINFO info{};
    info.cbSize = sizeof(info);
    info.fMask = MIM_BACKGROUND;
    if (GetMenuInfo(menu, &info)) state.menuInfos.emplace_back(menu, info);
    MENUINFO dark{};
    dark.cbSize = sizeof(dark);
    dark.fMask = MIM_BACKGROUND;
    dark.hbrBack = state.surface;
    SetMenuInfo(menu, &dark);
    const int count = GetMenuItemCount(menu);
    for (int i = 0; i < count; ++i) {
        MENUITEMINFOW item{};
        item.cbSize = sizeof(item);
        item.fMask = MIIM_FTYPE | MIIM_DATA | MIIM_SUBMENU | MIIM_STRING;
        if (!GetMenuItemInfoW(menu, static_cast<UINT>(i), TRUE, &item)) continue;
        if (item.fType & MFT_OWNERDRAW) continue;
        auto entry = std::make_unique<MenuItem>();
        entry->separator = (item.fType & MFT_SEPARATOR) != 0;
        entry->submenu = item.hSubMenu != nullptr;
        if (!entry->separator && item.cch > 0) {
            entry->text.resize(item.cch + 1);
            item.dwTypeData = entry->text.data();
            item.cch += 1;
            item.fMask = MIIM_STRING;
            if (GetMenuItemInfoW(menu, static_cast<UINT>(i), TRUE, &item)) entry->text.resize(item.cch);
            else entry->text.clear();
            item.fMask = MIIM_FTYPE | MIIM_DATA | MIIM_SUBMENU;
            GetMenuItemInfoW(menu, static_cast<UINT>(i), TRUE, &item);
        }
        state.restores.push_back(Restore{menu, static_cast<UINT>(i), item.fType, item.dwItemData});
        MENUITEMINFOW owner{};
        owner.cbSize = sizeof(owner);
        owner.fMask = MIIM_FTYPE | MIIM_DATA;
        owner.fType = item.fType | MFT_OWNERDRAW;
        owner.dwItemData = reinterpret_cast<ULONG_PTR>(entry.get());
        SetMenuItemInfoW(menu, static_cast<UINT>(i), TRUE, &owner);
        if (item.hSubMenu) convertMenu(item.hSubMenu, state);
        state.items.push_back(std::move(entry));
    }
}

const MenuItem* ourItem(ULONG_PTR data) {
    const auto* item = reinterpret_cast<const MenuItem*>(data);
    return item && item->magic == kItemMagic ? item : nullptr;
}

void measureItem(MEASUREITEMSTRUCT& measure, const MenuItem& item) {
    if (item.separator) {
        measure.itemWidth = 0;
        measure.itemHeight = static_cast<UINT>(menuPx(7));
        return;
    }
    HDC dc = GetDC(nullptr);
    HGDIOBJ old = SelectObject(dc, currentMenu->font);
    std::wstring label = item.text;
    std::wstring accelerator;
    if (const auto tab = label.find(L'\t'); tab != std::wstring::npos) {
        accelerator = label.substr(tab + 1);
        label.resize(tab);
    }
    RECT text{};
    DrawTextW(dc, label.c_str(), static_cast<int>(label.size()), &text, DT_SINGLELINE | DT_CALCRECT | DT_HIDEPREFIX);
    int width = text.right - text.left;
    if (!accelerator.empty()) {
        RECT extra{};
        DrawTextW(dc, accelerator.c_str(), static_cast<int>(accelerator.size()), &extra, DT_SINGLELINE | DT_CALCRECT | DT_HIDEPREFIX);
        width += menuPx(24) + (extra.right - extra.left);
    }
    TEXTMETRICW metrics{};
    GetTextMetricsW(dc, &metrics);
    SelectObject(dc, old);
    ReleaseDC(nullptr, dc);
    // A check column, the 12 px paddings, and room for a submenu arrow. Windows adds a check-mark width of its own
    // to owner-drawn items, which is taken back.
    width += menuPx(16) + 2 * menuPx(12) + (item.submenu ? menuPx(12) : 0);
    width -= GetSystemMetrics(SM_CXMENUCHECK) - 1;
    measure.itemWidth = static_cast<UINT>(std::max(width, 1));
    measure.itemHeight = static_cast<UINT>(metrics.tmHeight + 2 * menuPx(6));
}

void drawItem(const DRAWITEMSTRUCT& draw, const MenuItem& item) {
    HDC dc = draw.hDC;
    RECT rect = draw.rcItem;
    const bool hot = (draw.itemState & ODS_SELECTED) != 0 && !item.separator;
    const bool disabled = (draw.itemState & (ODS_GRAYED | ODS_DISABLED)) != 0;
    HBRUSH fill = CreateSolidBrush(colorRef(hot && !disabled ? blend(color::surface, color::accent, 0.35) : color::surface));
    FillRect(dc, &rect, fill);
    DeleteObject(fill);
    if (item.separator) {
        const int middle = (rect.top + rect.bottom) / 2;
        RECT line{rect.left, middle, rect.right, middle + menuPx(1)};
        HBRUSH brush = CreateSolidBrush(colorRef(color::line));
        FillRect(dc, &line, brush);
        DeleteObject(brush);
    } else {
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, colorRef(disabled ? color::heading : color::text));
        HGDIOBJ old = SelectObject(dc, currentMenu->font);
        const int pad = menuPx(12);
        const int check = menuPx(16);
        if (draw.itemState & ODS_CHECKED) {
            RECT mark{rect.left + pad, rect.top, rect.left + pad + check, rect.bottom};
            DrawTextW(dc, L"✓", 1, &mark, DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_NOPREFIX);
        }
        std::wstring label = item.text;
        std::wstring accelerator;
        if (const auto tab = label.find(L'\t'); tab != std::wstring::npos) {
            accelerator = label.substr(tab + 1);
            label.resize(tab);
        }
        const int arrow = item.submenu ? menuPx(12) : 0;
        RECT text{rect.left + pad + check, rect.top, rect.right - pad - arrow, rect.bottom};
        DrawTextW(dc, label.c_str(), static_cast<int>(label.size()), &text, DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_HIDEPREFIX);
        if (!accelerator.empty()) {
            DrawTextW(dc, accelerator.c_str(), static_cast<int>(accelerator.size()), &text, DT_SINGLELINE | DT_VCENTER | DT_RIGHT | DT_HIDEPREFIX);
        }
        if (item.submenu) {
            RECT mark{rect.right - pad - arrow, rect.top, rect.right - pad, rect.bottom};
            DrawTextW(dc, L"›", 1, &mark, DT_SINGLELINE | DT_VCENTER | DT_RIGHT | DT_NOPREFIX);
            // Keeps Windows from drawing its own arrow over the item.
            ExcludeClipRect(dc, rect.left, rect.top, rect.right, rect.bottom);
        }
        SelectObject(dc, old);
    }
}

LRESULT CALLBACK ownerProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR) {
    if (currentMenu && message == WM_MEASUREITEM) {
        auto* measure = reinterpret_cast<MEASUREITEMSTRUCT*>(lParam);
        if (measure->CtlType == ODT_MENU) {
            if (const auto* item = ourItem(measure->itemData)) {
                measureItem(*measure, *item);
                return TRUE;
            }
        }
    } else if (currentMenu && message == WM_DRAWITEM) {
        const auto* draw = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
        if (draw->CtlType == ODT_MENU) {
            if (const auto* item = ourItem(draw->itemData)) {
                drawItem(*draw, *item);
                return TRUE;
            }
        }
    }
    return DefSubclassProc(window, message, wParam, lParam);
}

// Paints the menu window's frame: surface inside a 1 px line border.
LRESULT CALLBACK menuWindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR) {
    if (message == WM_NCPAINT || message == WM_PRINT) {
        if (message == WM_PRINT) DefSubclassProc(window, message, wParam, lParam);
        HDC dc = message == WM_PRINT ? reinterpret_cast<HDC>(wParam) : GetWindowDC(window);
        if (dc) {
            RECT outer{};
            GetWindowRect(window, &outer);
            OffsetRect(&outer, -outer.left, -outer.top);
            RECT client{};
            GetClientRect(window, &client);
            POINT origin{0, 0};
            ClientToScreen(window, &origin);
            RECT screen{};
            GetWindowRect(window, &screen);
            OffsetRect(&client, origin.x - screen.left, origin.y - screen.top);
            const int saved = SaveDC(dc);
            ExcludeClipRect(dc, client.left, client.top, client.right, client.bottom);
            HBRUSH surface = CreateSolidBrush(colorRef(color::surface));
            FillRect(dc, &outer, surface);
            DeleteObject(surface);
            HBRUSH line = CreateSolidBrush(colorRef(color::line));
            FrameRect(dc, &outer, line);
            DeleteObject(line);
            RestoreDC(dc, saved);
            if (message == WM_NCPAINT) ReleaseDC(window, dc);
        }
        return 0;
    }
    if (message == WM_NCDESTROY) RemoveWindowSubclass(window, menuWindowProc, kMenuSubclass);
    return DefSubclassProc(window, message, wParam, lParam);
}

LRESULT CALLBACK menuHook(int code, WPARAM wParam, LPARAM lParam) {
    if (code == HC_ACTION && currentMenu) {
        const auto* call = reinterpret_cast<const CWPSTRUCT*>(lParam);
        if (call->message == WM_CREATE) {
            wchar_t name[16]{};
            if (GetClassNameW(call->hwnd, name, 16) && std::wstring_view{name} == L"#32768") {
                SetWindowSubclass(call->hwnd, menuWindowProc, kMenuSubclass, 0);
                const COLORREF border = colorRef(color::line);
                DwmSetWindowAttribute(call->hwnd, kDwmBorderColor, &border, sizeof(border));
            }
        }
    }
    return CallNextHookEx(currentMenu ? currentMenu->hook : nullptr, code, wParam, lParam);
}

} // namespace

UINT trackMenu(HMENU menu, UINT flags, int x, int y, HWND owner) {
    if (currentMenu) return static_cast<UINT>(TrackPopupMenu(menu, flags, x, y, 0, owner, nullptr));
    MenuState state;
    state.scale = monitorScale(MonitorFromPoint(POINT{x, y}, MONITOR_DEFAULTTONEAREST));
    state.font = CreateFontW(-std::max(1, roundAway(kSmallFontPx * state.scale)), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    state.surface = CreateSolidBrush(colorRef(color::surface));
    convertMenu(menu, state);
    currentMenu = &state;
    const bool subclassed = SetWindowSubclass(owner, ownerProc, kOwnerSubclass, 0) != FALSE;
    state.hook = SetWindowsHookExW(WH_CALLWNDPROC, menuHook, nullptr, GetCurrentThreadId());
    const auto result = TrackPopupMenu(menu, flags, x, y, 0, owner, nullptr);
    if (state.hook) UnhookWindowsHookEx(state.hook);
    if (subclassed) RemoveWindowSubclass(owner, ownerProc, kOwnerSubclass);
    currentMenu = nullptr;
    for (const auto& restore : state.restores) {
        MENUITEMINFOW item{};
        item.cbSize = sizeof(item);
        item.fMask = MIIM_FTYPE | MIIM_DATA;
        item.fType = restore.type;
        item.dwItemData = restore.data;
        SetMenuItemInfoW(restore.menu, restore.position, TRUE, &item);
    }
    for (auto& [handle, info] : state.menuInfos) SetMenuInfo(handle, &info);
    DeleteObject(state.surface);
    DeleteObject(state.font);
    return static_cast<UINT>(result);
}

#endif

} // namespace hypesuite
