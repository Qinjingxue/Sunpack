from __future__ import annotations

import ctypes
from ctypes import wintypes
import msvcrt
import os
from pathlib import Path


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateFileW.argtypes = (
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
)
_kernel32.CreateFileW.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.ReplaceFileW.argtypes = (
    wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
    wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID,
)
_kernel32.ReplaceFileW.restype = wintypes.BOOL
_kernel32.SetFileInformationByHandle.argtypes = (
    wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
)
_kernel32.SetFileInformationByHandle.restype = wintypes.BOOL


def rename_over_shared_file(source: Path, target: Path):
    """Atomically replace a watched name without exposing a backup of its old contents."""
    name = str(target.absolute())
    byte_count = len(name.encode("utf-16-le"))

    class RenameInfo(ctypes.Structure):
        _fields_ = [("flags", wintypes.DWORD), ("root", wintypes.HANDLE),
                    ("name_bytes", wintypes.DWORD), ("name", wintypes.WCHAR * (byte_count // 2 + 1))]

    # FileRenameInfoEx with REPLACE_IF_EXISTS | POSIX_SEMANTICS keeps existing
    # delete-shared readers on the old object while new opens see the replacement.
    info = RenameInfo(3, None, byte_count, name)
    handle = _kernel32.CreateFileW(str(source), 0x10000, 7, None, 3, 0, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not _kernel32.SetFileInformationByHandle(handle, 22, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        _kernel32.CloseHandle(handle)


def replace_shared_file(source: Path, target: Path):
    # Match the runtime's single-attempt atomic replacement: unlike MoveFileEx,
    # ReplaceFile permits a FILE_SHARE_DELETE reader to retain the old file.
    if _kernel32.ReplaceFileW(str(target), str(source), None, 0, None, None):
        return
    error = ctypes.get_last_error()
    if error in (2, 1175):  # Missing target or Modify-only directory ACL.
        source.replace(target)
    else:
        raise ctypes.WinError(error)


def open_shared_file(path: Path, mode="r", *, share=0x1 | 0x2 | 0x4, **kwargs):
    # Live reads and simulated downloads allow moves without closing the file.
    writing = mode[0] in "wa"
    handle = _kernel32.CreateFileW(
        str(path), 0x40000000 if writing else 0x80000000, share,
        None, {"w": 2, "a": 4}.get(mode[0], 3), 0x80, None,
    )
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, (os.O_WRONLY if writing else os.O_RDONLY) | os.O_BINARY)
    except BaseException:
        _kernel32.CloseHandle(handle)
        raise
    # Ownership passes to the descriptor, then to the returned stream.
    try:
        return os.fdopen(descriptor, mode, **kwargs)
    except BaseException:
        os.close(descriptor)
        raise


def marker_present(root: Path, marker_name: str) -> bool:
    return any(safe_rglob(root, marker_name))


def safe_rglob(root: Path, pattern: str):
    try:
        yield from root.rglob(pattern)
    except FileNotFoundError:
        return


def marker_was_extracted(root: Path, marker_name: str, marker_text: str) -> bool:
    """Return whether a file whose text equals the marker was produced under root."""
    return marker_scan_state(root, marker_name, marker_text) == "found"


def marker_scan_state(root: Path, marker_name: str, marker_text: str) -> str:
    candidate_exists = False
    read_length = len(marker_text) + 1

    for path in safe_rglob(root, marker_name):
        try:
            with open_shared_file(path, encoding="utf-8") as reader:
                if reader.read(read_length) == marker_text:
                    return "found"
        except UnicodeDecodeError:
            continue
        except OSError:
            candidate_exists = True
            continue
    for path in safe_rglob(root, "*"):
        try:
            if not path.is_file():
                continue
        except OSError:
            candidate_exists = True
            continue
        try:
            with open_shared_file(path, encoding="utf-8") as reader:
                if reader.read(read_length) == marker_text:
                    return "found"
        except UnicodeDecodeError:
            continue
        except OSError:
            candidate_exists = True
            continue
    return "locked" if candidate_exists else "missing"
