#pragma once

// Hype suite: the shared look, snapping, auto tile, and restore rules of hypefleet, HypeLLM Monitor, and HypeLimits.
// The contract is HYPE-SUITE.md. This file and hype_suite.cpp are shared byte-identical by the two C++ apps, so they
// hold nothing specific to either one. The geometry half is portable and tested on any host; the Win32 half is
// compiled only on Windows. Rects are physical pixels, right and bottom exclusive, unless a name says logical.

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace hypesuite {

// App ids carried in the HypeSuite.v1 property.
inline constexpr int kAppHypefleet = 1;
inline constexpr int kAppHypeLlm = 2;
inline constexpr int kAppHypeLimits = 3;

// Style tokens at 96 DPI, as 0xRRGGBB.
namespace color {
inline constexpr std::uint32_t background = 0x1f2127;
inline constexpr std::uint32_t surface = 0x252830;
inline constexpr std::uint32_t input = 0x2d3038;
inline constexpr std::uint32_t line = 0x393e49;
inline constexpr std::uint32_t text = 0xe8e9ec;
inline constexpr std::uint32_t textStrong = 0xf8fafc;
inline constexpr std::uint32_t textMuted = 0x9498a0;
inline constexpr std::uint32_t heading = 0x787e8a;
inline constexpr std::uint32_t trackIdle = 0x2e3038;
inline constexpr std::uint32_t trackActive = 0x4e525e;
inline constexpr std::uint32_t accent = 0x338ced;
inline constexpr std::uint32_t chartArea = 0x243c59;
inline constexpr std::uint32_t warnBackground = 0x763a0e;
inline constexpr std::uint32_t warnText = 0xffc460;
inline constexpr std::uint32_t errorBackground = 0x601e1e;
inline constexpr std::uint32_t errorText = 0xff8a80;
} // namespace color

// over blended toward top by amount (0..1), both 0xRRGGBB.
[[nodiscard]] std::uint32_t blend(std::uint32_t over, std::uint32_t top, double amount);

inline constexpr int kBodyFontPx = 16;
inline constexpr int kSmallFontPx = 13;
inline constexpr int kResizeEdgePx = 8;
inline constexpr double kSnapLogicalPx = 10.0;
inline constexpr double kOpacity = 0.97;

struct Rect {
    int left{0};
    int top{0};
    int right{0};
    int bottom{0};
    [[nodiscard]] int width() const { return right - left; }
    [[nodiscard]] int height() const { return bottom - top; }
    friend bool operator==(const Rect&, const Rect&) = default;
};

enum class Kind : int {
    // Any size at or above the minimum.
    Free = 1,
    // Height follows width at the preferred ratio.
    Aspect = 2,
    // Height is fixed at the preferred height; width is free.
    Content = 3,
};

[[nodiscard]] Kind kindFrom(int value);

// One window to tile, sizes in physical pixels.
struct Tile {
    Kind kind{Kind::Free};
    double minWidth{0};
    double minHeight{0};
    double prefWidth{0};
    double prefHeight{0};
};

// Which edges an interactive resize moves; none means a move.
struct Edges {
    bool left{false};
    bool top{false};
    bool right{false};
    bool bottom{false};
    [[nodiscard]] bool any() const { return left || top || right || bottom; }
    friend bool operator==(const Edges&, const Edges&) = default;
};

// Round half away from zero.
[[nodiscard]] int roundAway(double value);

// Offsets a dragged frame so an edge meets a peer or the work area within threshold. Ties keep the first candidate:
// peers in order, each as P.right-R.left, P.left-R.left, P.left-R.right, P.right-R.right, then the work area.
[[nodiscard]] Rect snapMove(Rect rect, std::span<const Rect> peers, Rect work, int threshold);
// Moves only the dragged edges onto a nearby peer or work-area edge.
[[nodiscard]] Rect snapResize(Rect rect, Edges edges, std::span<const Rect> peers, Rect work, int threshold);

// Frame rects that tile the windows, in order, over the work area.
[[nodiscard]] std::vector<Rect> layout(Rect area, std::span<const Tile> tiles);

// The lParam of HypeSuite.v1.Place: left and top as int16, width and height as uint16, low bits first.
[[nodiscard]] std::uint64_t packPlace(Rect frame);
[[nodiscard]] Rect unpackPlace(std::uint64_t value);

// How a window may be sized, in physical pixels, for an interactive resize.
struct Sizing {
    Kind kind{Kind::Free};
    int minWidth{1};
    int minHeight{1};
    // The aspect ratio for Aspect; ignored otherwise.
    double prefWidth{1};
    double prefHeight{1};
};

// The frame an interactive drag proposes: start moved by (dx, dy) on the dragged edges, or wholly for a move, held
// to the minimum with the far edge kept. An aspect window follows the larger of its dragged dimensions and derives
// the other; a content window keeps its height. When snapping, the moved edges then snap to peers and the work area.
[[nodiscard]] Rect dragFrame(Rect start, Edges edges, int dx, int dy, const Sizing& sizing, std::span<const Rect> peers,
                             Rect work, int threshold, bool snap);

// One monitor, with its scale (effective DPI / 96).
struct Monitor {
    std::wstring device;
    Rect bounds;
    Rect work;
    double scale{1};
    bool primary{false};
};

// A frame saved in logical pixels: physical divided by the scale of the monitor it was on. Kept fractional, so a
// frame at 150% comes back on the same physical pixel instead of drifting one per save.
struct SavedFrame {
    double left{0};
    double top{0};
    double width{0};
    double height{0};
    std::wstring device;
};

// "left,top,width,height,device" with up to 3 decimals, and back. Malformed text gives nothing.
[[nodiscard]] std::wstring formatFrame(const SavedFrame& frame);
[[nodiscard]] std::optional<SavedFrame> parseFrame(std::wstring_view text);

// The frame of a window in logical pixels on the monitor holding its center, else the nearest.
[[nodiscard]] SavedFrame saveFrame(Rect frame, std::span<const Monitor> monitors);
// Where a saved frame goes now: on its monitor at that monitor's scale when the center is inside it; else on the
// monitor that contains the center at its own scale; else the same size, shrunk to fit, centered on the primary
// work area.
[[nodiscard]] Rect restoreFrame(const SavedFrame& frame, std::span<const Monitor> monitors);
// Whether a frame's center is on any monitor; a window whose center left every monitor is restored again.
[[nodiscard]] bool centerOnAnyMonitor(Rect frame, std::span<const Monitor> monitors);

#ifdef _WIN32

[[nodiscard]] COLORREF colorRef(std::uint32_t rgb);

// Window properties (section 2). Sizes are logical pixels.
struct WindowRole {
    int app{0};
    int rank{0};
    Kind kind{Kind::Free};
    int minWidth{0};
    int minHeight{0};
    int prefWidth{0};
    int prefHeight{0};
};
void setProperties(HWND window, const WindowRole& role);
// Updates the preferred size, as content changes.
void setPreferred(HWND window, int prefWidth, int prefHeight);
// Call on WM_NCDESTROY.
void removeProperties(HWND window);

// Effective DPI / 96 of the window's monitor, and of a monitor.
[[nodiscard]] double windowScale(HWND window);
[[nodiscard]] double monitorScale(HMONITOR monitor);
[[nodiscard]] std::vector<Monitor> monitors();

// The visible frame (DWM extended frame bounds, else the window rect), and the window rect that shows a frame.
[[nodiscard]] Rect visibleFrame(HWND window);
[[nodiscard]] Rect windowRectForFrame(HWND window, Rect frame);

// A participating window found on screen, sizes logical.
struct Peer {
    HWND window{};
    int rank{0};
    Kind kind{Kind::Free};
    int minWidth{0};
    int minHeight{0};
    int prefWidth{0};
    int prefHeight{0};
    Rect frame;
};
// Visible, not minimized top-level windows of any app carrying HypeSuite.v1, by rank and then window handle.
[[nodiscard]] std::vector<Peer> peers();

// The registered HypeSuite.v1.Place message, and letting it through to a window from any integrity level.
[[nodiscard]] UINT placeMessage();
void allowPlace(HWND window);
// Applies a Place lParam to a window, bypassing the app's own snap and aspect rules. The caller then re-renders
// and saves the window's frame.
void applyPlace(HWND window, LPARAM lParam);

// Tiles every peer on the monitor under point (screen coordinates) and posts each one its frame.
void autoTile(POINT screenPoint);

// Square corners on Windows 11 and no window region.
void squareCorners(HWND window);
// WS_EX_LAYERED at the suite opacity.
void applyOpacity(HWND window);
// The 1 px line border, scaled, inside a client rect.
void drawBorder(HDC dc, const RECT& client, double scale);

// The resize edges under a client point: kResizeEdgePx logical on every side and corner. A window whose
// HypeSuite.Kind is content has no top or bottom edge, since its height follows its content.
[[nodiscard]] Edges edgesAt(HWND window, POINT client);
// The sizing cursor for edges, or nullptr for none.
[[nodiscard]] LPCWSTR cursorFor(Edges edges);

// An interactive move or resize run by the app's own mouse handling, with snapping.
class Drag {
public:
    // Starts on a button-down at a screen point and captures the mouse.
    void begin(HWND window, POINT screen, Edges edges);
    // The window rect to show for the cursor at screen, or nothing while within slop pixels of the start.
    // Holding Shift turns snapping off.
    [[nodiscard]] std::optional<RECT> step(POINT screen, const Sizing& sizing, int slop);
    // Ends the drag and releases the mouse; returns whether the window moved past the slop.
    bool end();
    // Forgets the drag without releasing capture, for WM_CAPTURECHANGED.
    void cancel() { active_ = false; }
    [[nodiscard]] bool active() const { return active_; }
    [[nodiscard]] bool resizing() const { return active_ && edges_.any(); }
    [[nodiscard]] bool moved() const { return moved_; }

private:
    HWND window_{};
    bool active_{false};
    bool moved_{false};
    Edges edges_;
    POINT start_{};
    Rect startFrame_;
};

// Shows a context menu drawn in the suite's dark style and returns the chosen command, as TrackPopupMenu with
// TPM_RETURNCMD does. Every item, submenus included, becomes owner-drawn for the call; owner gets its draw messages
// through a temporary subclass, so its window procedure needs no change.
UINT trackMenu(HMENU menu, UINT flags, int x, int y, HWND owner);

#endif

} // namespace hypesuite
