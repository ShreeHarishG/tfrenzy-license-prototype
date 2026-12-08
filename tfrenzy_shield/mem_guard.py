"""Runtime memory pinning, process hardening & debugger inspection guards (v0.25)."""

from __future__ import annotations

import ctypes
import ctypes.util
import ctypes.wintypes
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

from .errors import ShieldVerificationError

_PR_SET_DUMPABLE = 4


def wipe_buffer(buf: Optional[bytearray]) -> None:
    """Deterministically overwrites a mutable bytearray with zeros."""
    if buf is None or len(buf) == 0:
        return
    try:
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(arr, 0, len(buf))
    except Exception:
        buf[:] = b"\x00" * len(buf)


def _get_posix_libc() -> Optional[Any]:
    name = ctypes.util.find_library("c")
    if not name:
        return None
    try:
        return ctypes.CDLL(name)
    except OSError:
        return None


def pin_bytearray(buf: bytearray) -> bool:
    """
    Best-effort OS memory page locking (`VirtualLock` on Windows, `mlock` on POSIX)
    so sensitive plaintext bytes (keys, decrypted model buffers) stay off swap/pagefile.
    Returns True if OS pinning succeeded.
    """
    if len(buf) == 0:
        return True
    try:
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        addr = ctypes.addressof(arr)
        size = len(buf)

        if sys.platform.startswith("win"):
            k32 = ctypes.windll.kernel32
            k32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            k32.VirtualLock.restype = ctypes.wintypes.BOOL
            return bool(k32.VirtualLock(addr, size))

        libc = _get_posix_libc()
        if libc is not None and hasattr(libc, "mlock"):
            libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            libc.mlock.restype = ctypes.c_int
            return libc.mlock(addr, size) == 0
    except Exception:
        return False
    return False


def unpin_bytearray(buf: bytearray) -> bool:
    """Unlocks previously pinned memory pages (`VirtualUnlock` / `munlock`)."""
    if len(buf) == 0:
        return True
    try:
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        addr = ctypes.addressof(arr)
        size = len(buf)

        if sys.platform.startswith("win"):
            k32 = ctypes.windll.kernel32
            k32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            k32.VirtualUnlock.restype = ctypes.wintypes.BOOL
            return bool(k32.VirtualUnlock(addr, size))

        libc = _get_posix_libc()
        if libc is not None and hasattr(libc, "munlock"):
            libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            libc.munlock.restype = ctypes.c_int
            return libc.munlock(addr, size) == 0
    except Exception:
        return False
    return False


@contextmanager
def pinned_secret_buffer(buf: bytearray) -> Iterator[bytearray]:
    """
    Pins `buf` in RAM during active use, then deterministically wipes & unpins on exit.
    """
    pinned = pin_bytearray(buf)
    try:
        yield buf
    finally:
        wipe_buffer(buf)
        if pinned:
            unpin_bytearray(buf)


def harden_process_memory() -> Dict[str, Any]:
    """
    Applies OS-level process dump hardening where supported (e.g. `PR_SET_DUMPABLE=0` on Linux).
    """
    core_dumps_disabled = False
    if sys.platform.startswith("linux"):
        libc = _get_posix_libc()
        if libc is not None and hasattr(libc, "prctl"):
            try:
                libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
                libc.prctl.restype = ctypes.c_int
                core_dumps_disabled = libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
            except Exception:
                core_dumps_disabled = False
    return {
        "platform": sys.platform,
        "coreDumpsDisabled": core_dumps_disabled,
    }


def detect_debugger() -> Optional[str]:
    """
    Checks for active Python trace/profile hooks and OS native/ptrace debuggers.
    Returns a reason string if detected, or None.
    """
    if sys.gettrace() is not None:
        return "Python trace hook (sys.gettrace) is active."
    if sys.getprofile() is not None:
        return "Python profile hook (sys.getprofile) is active."

    if sys.platform.startswith("win"):
        try:
            k32 = ctypes.windll.kernel32
            k32.IsDebuggerPresent.restype = ctypes.wintypes.BOOL
            if k32.IsDebuggerPresent():
                return "Windows native debugger detected (IsDebuggerPresent)."

            k32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
            k32.CheckRemoteDebuggerPresent.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(ctypes.wintypes.BOOL),
            ]
            k32.CheckRemoteDebuggerPresent.restype = ctypes.wintypes.BOOL
            remote_flag = ctypes.wintypes.BOOL(0)
            if k32.CheckRemoteDebuggerPresent(k32.GetCurrentProcess(), ctypes.byref(remote_flag)):
                if remote_flag.value:
                    return "Remote Windows debugger detected (CheckRemoteDebuggerPresent)."
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        status_path = Path("/proc/self/status")
        try:
            if status_path.exists():
                for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("TracerPid:"):
                        pid_val = int(line.split(":", 1)[1].strip())
                        if pid_val != 0:
                            return f"Linux TracerPid={pid_val} debugger attached."
        except Exception:
            pass

    return None


def assert_no_debugger() -> None:
    """Raises ShieldVerificationError if a debugger or Python trace hook is attached."""
    reason = detect_debugger()
    if reason is not None:
        raise ShieldVerificationError("DEBUGGER_DETECTED", reason)
