"""Local boot identity and suspend-inclusive elapsed time for MYCELIUM S3e."""

import ctypes
import sys
import time
from uuid import UUID


_LINUX_BOOT_ID = '/proc/sys/kernel/random/boot_id'
_SYSTEM_BOOT_ENVIRONMENT_INFORMATION = 90
_WINDOWS_BOOT_INFO_SIZE = 32
_GUID_SIZE = 16


def _windows_sample():
    query = ctypes.WinDLL('ntdll.dll').NtQuerySystemInformation
    query.argtypes = (ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                      ctypes.POINTER(ctypes.c_uint32))
    query.restype = ctypes.c_int32
    boot_info = ctypes.create_string_buffer(_WINDOWS_BOOT_INFO_SIZE)
    returned = ctypes.c_uint32()
    status = query(_SYSTEM_BOOT_ENVIRONMENT_INFORMATION, boot_info,
                   ctypes.sizeof(boot_info), ctypes.byref(returned))
    if status != 0 or not _GUID_SIZE <= returned.value <= ctypes.sizeof(boot_info):
        return None

    ticks = ctypes.WinDLL('kernel32.dll').GetTickCount64
    ticks.argtypes = ()
    ticks.restype = ctypes.c_uint64
    return UUID(bytes_le=boot_info.raw[:_GUID_SIZE]), ticks() / 1000.0


def _linux_sample():
    with open(_LINUX_BOOT_ID, encoding='ascii') as source:
        boot_id = UUID(source.read().strip())
    return boot_id, time.clock_gettime(time.CLOCK_BOOTTIME)


def trusted_clock() -> tuple[str, float] | None:
    """Return (boot domain, elapsed seconds including sleep), or None without proof."""
    platform = sys.platform
    try:
        if platform == 'win32':
            sample = _windows_sample()
        elif platform == 'linux':
            sample = _linux_sample()
        else:
            return None
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        return None
    if sample is None:
        return None
    boot_id, elapsed = sample
    if boot_id.int == 0 or not 0 <= elapsed < 2**53:
        return None
    return f'{platform}:{boot_id}', elapsed
