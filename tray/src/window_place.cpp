#include "window_place.hpp"

#include <algorithm>
#include <vector>

namespace hypellm_monitor {

double scaleFor(hypesuite::Rect frame, std::span<const hypesuite::Monitor> monitors) {
    const int x = frame.left + frame.width() / 2;
    const int y = frame.top + frame.height() / 2;
    const hypesuite::Monitor* primary = nullptr;
    for (const auto& monitor : monitors) {
        const auto& b = monitor.bounds;
        if (x >= b.left && x < b.right && y >= b.top && y < b.bottom) return monitor.scale > 0.0 ? monitor.scale : 1.0;
        if (monitor.primary) primary = &monitor;
    }
    return primary && primary->scale > 0.0 ? primary->scale : 1.0;
}

hypesuite::Rect atLeastMinimum(hypesuite::Rect frame, double scale) {
    const double s = scale > 0.0 ? scale : 1.0;
    const int width = std::max(frame.width(), hypesuite::roundAway(kMonitorMinWidth * s));
    const int height = std::max(frame.height(), hypesuite::roundAway(kMonitorMinHeight * s));
    return hypesuite::Rect{frame.left, frame.top, frame.left + width, frame.top + height};
}

namespace {

hypesuite::Rect restoredFrame(const StoredPlacement& stored, std::span<const hypesuite::Monitor> monitors) {
    if (stored.frame) {
        if (const auto saved = hypesuite::parseFrame(*stored.frame)) return hypesuite::restoreFrame(*saved, monitors);
    }
    if (stored.legacyX && stored.legacyY) {
        // Physical px from an older build: restored by the same rule, but at
        // scale 1 on every monitor, since they were never divided by one.
        std::vector<hypesuite::Monitor> physical(monitors.begin(), monitors.end());
        for (auto& monitor : physical) monitor.scale = 1.0;
        const int width = std::max(stored.legacyWidth.value_or(kMonitorDefaultWidth), kMonitorMinWidth);
        return hypesuite::restoreFrame(hypesuite::SavedFrame{static_cast<double>(*stored.legacyX), static_cast<double>(*stored.legacyY), static_cast<double>(width), kMonitorDefaultHeight, L""}, physical);
    }
    return hypesuite::restoreFrame(
        hypesuite::SavedFrame{kMonitorDefaultX, kMonitorDefaultY, kMonitorDefaultWidth, kMonitorDefaultHeight, L""}, monitors);
}

} // namespace

hypesuite::Rect startupFrame(const StoredPlacement& stored, std::span<const hypesuite::Monitor> monitors) {
    const hypesuite::Rect frame = restoredFrame(stored, monitors);
    return atLeastMinimum(frame, scaleFor(frame, monitors));
}

hypesuite::Rect contentFrame(hypesuite::Rect frame, int contentLogical, int& appliedContent, double scale, hypesuite::Rect work,
                             HeightRule rule) {
    if (rule == HeightRule::Defer) return frame;
    if (rule == HeightRule::Keep || (rule == HeightRule::Follow && contentLogical == appliedContent)) {
        appliedContent = contentLogical;
        return frame;
    }
    appliedContent = contentLogical;
    int height = std::max(1, hypesuite::roundAway(contentLogical * (scale > 0.0 ? scale : 1.0)));
    if (work.height() > 0) height = std::min(height, work.height());
    return hypesuite::Rect{frame.left, frame.top, frame.right, frame.top + height};
}

} // namespace hypellm_monitor
