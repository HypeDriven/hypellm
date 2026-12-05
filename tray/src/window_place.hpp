#pragma once

// Where the floating monitor opens and how tall it is: the monitor's own glue
// around the Hype suite module (hype_suite.hpp), kept portable so it is tested
// on any host. The suite's rules themselves live in the module.

#include "hype_suite.hpp"

#include <optional>
#include <span>
#include <string>

namespace hypellm_monitor {

// Section 2 identity of the floating monitor: a content window (its height is
// what its rows need; its width is the user's), sizes in logical px.
inline constexpr int kMonitorRank = hypesuite::kAppHypeLlm * 100 + 0;
inline constexpr int kMonitorMinWidth = 140;
// The content's own floor (a status line), so a frame can never collapse to
// nothing: a Place or a saved frame under it is raised to it.
inline constexpr int kMonitorMinHeight = 40;
inline constexpr int kMonitorDefaultX = 30;
inline constexpr int kMonitorDefaultY = 30;
inline constexpr int kMonitorDefaultWidth = 250;
inline constexpr int kMonitorDefaultHeight = 80;

// What the registry holds under Software\HypeLLM\Monitor. `frame` is the
// suite's saved frame (logical px and a device name); X, Y and Width are what
// builds before the suite contract wrote: the physical window rect's left,
// top and width, with no monitor named.
struct StoredPlacement {
    std::optional<std::wstring> frame;
    std::optional<int> legacyX;
    std::optional<int> legacyY;
    std::optional<int> legacyWidth;
};

// The frame to open at, by section 5's startup rule. A saved frame that does
// not parse falls back to the legacy values, and those to the default.
[[nodiscard]] hypesuite::Rect startupFrame(const StoredPlacement& stored, std::span<const hypesuite::Monitor> monitors);

// The scale of the monitor holding `frame`'s centre; the primary's, or 1, when
// none does.
[[nodiscard]] double scaleFor(hypesuite::Rect frame, std::span<const hypesuite::Monitor> monitors);

// `frame` raised to the monitor's minimum size at `scale`, its top-left kept.
// A sender's bad rect or a damaged saved frame must not make the window
// vanish.
[[nodiscard]] hypesuite::Rect atLeastMinimum(hypesuite::Rect frame, double scale);

// How a content window's height answers a layout pass.
enum class HeightRule {
    // Follow the content only when the content's height changed since it was
    // last applied, so a height a tile or a restore gave is kept until then.
    Follow,
    // Follow the content now (the scale changed).
    Force,
    // Keep the height (a Place just set it) and take the content as applied.
    Keep,
    // Leave the height and the applied mark alone (a drag owns the frame); a
    // change in content is taken up by the next Follow.
    Defer,
};

// The frame for `contentLogical` px of content at `scale`. Left, top and
// width never move; the height is held to the work area's.
[[nodiscard]] hypesuite::Rect contentFrame(hypesuite::Rect frame, int contentLogical, int& appliedContent, double scale,
                                           hypesuite::Rect work, HeightRule rule);

} // namespace hypellm_monitor
