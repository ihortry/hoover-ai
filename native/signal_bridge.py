"""
Zero-polling POSIX signal bridge for Python processes running inside AppKit's `NSApp.run()`.

Why this exists:
    CPython runs Python signal handlers only when the main thread executes Python
    bytecode. While Cocoa's `NSApp.run()` owns the main thread with no Python
    callbacks firing, `SIGTERM` and `SIGHUP` stay queued indefinitely.

    This bridge registers a non-blocking pipe with `signal.set_wakeup_fd()` and
    monitors the read end with `NSFileHandle`. When a signal arrives, CPython's
    C-level handler writes a byte to the pipe, waking the Cocoa run loop with
    zero timers and zero idle CPU wakeups.

Requires macOS with PyObjC (`Foundation`, `objc`) at runtime.
"""

from __future__ import annotations

import os
import signal
from collections.abc import Callable

import Foundation
import objc

# Retain pipe descriptors, file handle, and observer for the lifetime of the process.
_RETAINED_BRIDGE_OBJECTS: list[object] = []


class _SignalPipeObserver(Foundation.NSObject):
    """Cocoa notification observer that drains the CPython signal wakeup pipe."""

    def initWithHandle_fd_(self, file_handle, read_fd: int):
        self = objc.super(_SignalPipeObserver, self).init()  # noqa: PLW0642 - PyObjC init idiom
        if self is None:
            return None
        self.file_handle = file_handle
        self.read_fd = read_fd
        return self

    def dataAvailable_(self, _notification) -> None:
        try:
            while os.read(self.read_fd, 512):
                pass
        except BlockingIOError:
            pass
        except OSError:
            return
        # Returning from this Objective-C callback re-enters Python so queued handlers execute.
        self.file_handle.waitForDataInBackgroundAndNotify()


def install(
    handler: Callable[[int, object], None],
    signals: tuple[int, ...] = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT),
) -> None:
    """Install the wakeup-pipe signal bridge on the main thread before calling `NSApp.run()`."""
    read_fd, write_fd = os.pipe()
    os.set_blocking(read_fd, False)
    os.set_blocking(write_fd, False)
    signal.set_wakeup_fd(write_fd, warn_on_full_buffer=False)

    for sig in signals:
        signal.signal(sig, handler)

    file_handle = (
        Foundation.NSFileHandle.alloc().initWithFileDescriptor_closeOnDealloc_(
            read_fd, False
        )
    )
    observer = _SignalPipeObserver.alloc().initWithHandle_fd_(file_handle, read_fd)
    Foundation.NSNotificationCenter.defaultCenter().addObserver_selector_name_object_(
        observer,
        b"dataAvailable:",
        Foundation.NSFileHandleDataAvailableNotification,
        file_handle,
    )
    file_handle.waitForDataInBackgroundAndNotify()
    _RETAINED_BRIDGE_OBJECTS.extend([read_fd, write_fd, file_handle, observer])
