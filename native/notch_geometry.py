"""
macOS Notch HUD geometry and Bezier shell path helpers.

Computes the exact hardware notch bounds from `NSScreen.safeAreaInsets` and the
gap between `auxiliaryTopLeftArea` and `auxiliaryTopRightArea`. Displays without
a hardware notch fall back to a centered top pill matching the menu bar height.

Requires macOS with PyObjC (`AppKit`, `Foundation`, `Quartz`) at runtime.
"""

from __future__ import annotations

from dataclasses import dataclass

import AppKit
import Foundation
import Quartz

CONCAVE_EAR_RADIUS: float = (
    8.0  # Concave corner radius joining the shell to the top screen edge
)
EXPANDED_BOTTOM_RADIUS: float = 18.0  # Bottom corner radius in expanded/idle HUD states
COLLAPSED_NOTCH_RADIUS: float = (
    9.0  # Bottom corner radius when collapsed around the notch
)
FALLBACK_PILL_WIDTH: float = (
    180.0  # Centered top-pill width on external/non-notched displays
)
COLLAPSED_BORDER_WIDTH: float = (
    2.0  # Extra margin so the highlight stroke clears the hardware notch
)


@dataclass(frozen=True)
class NotchRect:
    """Global macOS screen coordinates describing the hardware notch or fallback top pill."""

    x: float
    max_y: float
    width: float
    height: float
    has_notch: bool

    @property
    def mid_x(self) -> float:
        return self.x + self.width / 2.0


def built_in_screen():
    """Return the built-in macOS display (where the notch lives), falling back to `mainScreen`."""
    for screen in AppKit.NSScreen.screens() or []:
        display_id = screen.deviceDescription().get("NSScreenNumber")
        if display_id is not None and Quartz.CGDisplayIsBuiltin(int(display_id)):
            return screen
    return AppKit.NSScreen.mainScreen()


def notch_rect(screen) -> NotchRect:
    """Measure the hardware notch rectangle on `screen`, or synthesize a top-center pill."""
    screen_frame = screen.frame()
    screen_top_y = float(screen_frame.origin.y + screen_frame.size.height)

    top_safe_inset = (
        float(screen.safeAreaInsets().top) if hasattr(screen, "safeAreaInsets") else 0.0
    )
    left_aux_area = (
        screen.auxiliaryTopLeftArea()
        if hasattr(screen, "auxiliaryTopLeftArea")
        else None
    )
    right_aux_area = (
        screen.auxiliaryTopRightArea()
        if hasattr(screen, "auxiliaryTopRightArea")
        else None
    )

    if (
        top_safe_inset > 0
        and left_aux_area is not None
        and right_aux_area is not None
        and left_aux_area.size.width > 0
        and right_aux_area.size.width > 0
    ):
        notch_left_x = float(left_aux_area.origin.x + left_aux_area.size.width)
        notch_right_x = float(right_aux_area.origin.x)
        if notch_right_x > notch_left_x:
            return NotchRect(
                x=notch_left_x,
                max_y=screen_top_y,
                width=notch_right_x - notch_left_x,
                height=top_safe_inset,
                has_notch=True,
            )

    visible_frame = screen.visibleFrame()
    menu_bar_height = screen_top_y - float(
        visible_frame.origin.y + visible_frame.size.height
    )
    pill_height = menu_bar_height if menu_bar_height > 0 else 24.0
    screen_mid_x = float(screen_frame.origin.x + screen_frame.size.width / 2.0)
    return NotchRect(
        x=screen_mid_x - FALLBACK_PILL_WIDTH / 2.0,
        max_y=screen_top_y,
        width=FALLBACK_PILL_WIDTH,
        height=pill_height,
        has_notch=False,
    )


def shell_frame(notch: NotchRect, content_width: float, content_height: float):
    """Compute the AppKit window frame hanging flush from the top of the display."""
    body_width = max(content_width, notch.width)
    total_width = body_width + 2.0 * CONCAVE_EAR_RADIUS
    total_height = notch.height + content_height
    return Foundation.NSMakeRect(
        round(notch.mid_x - total_width / 2.0),
        notch.max_y - total_height,
        total_width,
        total_height,
    )


def collapsed_frame(notch: NotchRect):
    """Compute the collapsed window frame hugging the hardware notch silhouette."""
    total_width = notch.width + 2.0 * CONCAVE_EAR_RADIUS + 2.0 * COLLAPSED_BORDER_WIDTH
    total_height = notch.height + COLLAPSED_BORDER_WIDTH
    return Foundation.NSMakeRect(
        round(notch.mid_x - total_width / 2.0),
        notch.max_y - total_height,
        total_width,
        total_height,
    )


def bottom_radius_for(current_height: float, notch_height: float) -> float:
    """Interpolate bottom corner radius smoothly as the HUD expands below the notch."""
    extra_height = max(0.0, current_height - notch_height)
    return max(
        COLLAPSED_NOTCH_RADIUS,
        min(EXPANDED_BOTTOM_RADIUS, COLLAPSED_NOTCH_RADIUS + extra_height * 0.5),
    )


def shell_path(
    width: float,
    height: float,
    bottom_radius: float,
    ear_radius: float = CONCAVE_EAR_RADIUS,
    closed: bool = True,
):
    """Construct an `NSBezierPath` with a flat top edge, concave ears, and rounded bottom corners."""
    path = AppKit.NSBezierPath.bezierPath()
    clamped_radius = min(bottom_radius, (width - 2.0 * ear_radius) / 2.0, height / 2.0)

    path.moveToPoint_((0.0, height))
    path.curveToPoint_controlPoint1_controlPoint2_(
        (ear_radius, height - ear_radius),
        (ear_radius * 0.55, height),
        (ear_radius, height - ear_radius * 0.45),
    )
    path.lineToPoint_((ear_radius, clamped_radius))
    path.appendBezierPathWithArcFromPoint_toPoint_radius_(
        (ear_radius, 0.0),
        (ear_radius + clamped_radius, 0.0),
        clamped_radius,
    )
    path.lineToPoint_((width - ear_radius - clamped_radius, 0.0))
    path.appendBezierPathWithArcFromPoint_toPoint_radius_(
        (width - ear_radius, 0.0),
        (width - ear_radius, clamped_radius),
        clamped_radius,
    )
    path.lineToPoint_((width - ear_radius, height - ear_radius))
    path.curveToPoint_controlPoint1_controlPoint2_(
        (width, height),
        (width - ear_radius, height - ear_radius * 0.45),
        (width - ear_radius * 0.55, height),
    )
    if closed:
        path.closePath()
    return path
