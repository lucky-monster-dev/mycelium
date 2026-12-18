'''Local credential records in an existing directory on a local filesystem.

Linux requires an owned 0700 directory and owned 0600 records. Its checksum
detects corruption, not tampering by the same UID. Windows protects records
with current-user DPAPI; use a directory whose ACL you trust. On both platforms
the caller must trust the directory's ancestors.
'''

import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath
from uuid import uuid4


_MAGIC = b'MYCELIUM-CREDENTIALS\x01'
_WINDOWS_MAGIC = b'MYCELIUM-DPAPI\x01'
_DIGEST_SIZE = hashlib.sha256().digest_size

if sys.platform == 'win32':
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]

    _crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    _kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    _blob_pointer = ctypes.POINTER(_Blob)
    for _operation in (_crypt.CryptProtectData, _crypt.CryptUnprotectData):
        _operation.argtypes = [_blob_pointer, ctypes.c_void_p, _blob_pointer,
                               ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                               _blob_pointer]
        _operation.restype = wintypes.BOOL
    _kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel.LocalFree.restype = wintypes.HLOCAL
    _kernel.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    _kernel.MoveFileExW.restype = wintypes.BOOL
    _kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.HANDLE]
    _kernel.CreateFileW.restype = wintypes.HANDLE
    _kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel.CloseHandle.restype = wintypes.BOOL

    _CRYPTPROTECT_UI_FORBIDDEN = 0x1
    _MOVEFILE_REPLACE_EXISTING = 0x1
    _MOVEFILE_WRITE_THROUGH = 0x8
    _GENERIC_READ = 0x80000000
    _FILE_SHARE_ALL = 0x7
    _OPEN_EXISTING = 3
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _is_reserved = getattr(os.path, 'isreserved', None)


def _dpapi(payload, *, decrypt=False):
    source_buffer = (ctypes.c_ubyte * len(payload)).from_buffer_copy(payload)
    source = _Blob(len(payload), source_buffer)
    destination = _Blob()
    operation = _crypt.CryptUnprotectData if decrypt else _crypt.CryptProtectData
    try:
        if not operation(ctypes.byref(source), None, None, None, None,
                         _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(destination)):
            if decrypt:
                raise ValueError('Invalid or inaccessible DPAPI record')
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(destination.data, destination.size)
    finally:
        if destination.data:
            if decrypt:
                ctypes.memset(destination.data, 0, destination.size)
            _kernel.LocalFree(destination.data)


def _path(path):
    path = Path(path)
    if path.name in ('', '..'):
        raise ValueError('A record filename is required')
    if sys.platform == 'win32':
        path = path.absolute()
        if path.drive.startswith('\\') or any(
            ':' in part or part.endswith((' ', '.')) or
            (_is_reserved(part) if _is_reserved else PureWindowsPath(part).is_reserved())
            for part in path.parts[1:]
        ):
            raise ValueError('A local record path is required')
    return path


def _validate_keys(data):
    if isinstance(data, dict):
        for key, value in data.items():
            if not isinstance(key, str):
                raise TypeError('JSON object keys must be strings')
            _validate_keys(value)
    elif isinstance(data, (tuple, list)):
        for value in data:
            _validate_keys(value)


def _encode(data):
    if not isinstance(data, dict):
        raise TypeError('Credential data must be a dict')
    payload = json.dumps(data, ensure_ascii=True, allow_nan=False).encode('ascii')
    _validate_keys(data)
    return _frame(payload, _MAGIC)


def _reject_json_constant(_value):
    raise ValueError('Non-JSON numeric constant')


def _frame(payload, magic):
    return magic + hashlib.sha256(payload).digest() + payload


def _unframe(record, magic):
    header_size = len(magic) + _DIGEST_SIZE
    digest, payload = record[len(magic):header_size], record[header_size:]
    if not record.startswith(magic) or not hmac.compare_digest(
        digest, hashlib.sha256(payload).digest()
    ):
        raise ValueError('Invalid credential record integrity')
    return payload


def _decode(record):
    payload = _unframe(record, _MAGIC)
    try:
        data = json.loads(payload.decode('ascii'), parse_constant=_reject_json_constant)
    except (ValueError, RecursionError):
        raise ValueError('Invalid credential record JSON') from None
    if not isinstance(data, dict):
        raise ValueError('Credential record must contain a JSON object')
    return data


@contextmanager
def _private_directory(parent):
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError('Credential directory must be owned and mode 0700')
        yield directory
    finally:
        os.close(directory)


def _check_file(info):
    if not stat.S_ISREG(info.st_mode):
        raise PermissionError('Credential record must be a regular file')
    if sys.platform == 'linux':
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError('Credential record must be owned and mode 0600')
    elif info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError('Credential record must not be a reparse point')


def _write_record(stream, record):
    stream.write(record)
    stream.flush()
    os.fsync(stream.fileno())


def _save_linux(path, record, replace):
    with _private_directory(path.parent) as directory:
        if replace:
            try:
                info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                _check_file(info)
        temporary = '.mycelium-' + uuid4().hex + '.tmp'
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                _write_record(stream, record)
            if replace:
                os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            else:
                os.link(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory,
                        follow_symlinks=False)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass
        os.fsync(directory)


def _check_windows_directory(parent):
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError('Credential directory must be a real directory')


def _save_windows(path, record, replace):
    _check_windows_directory(path.parent)
    if replace:
        try:
            info = path.lstat()
        except FileNotFoundError:
            pass
        else:
            _check_file(info)
    with tempfile.NamedTemporaryFile(mode='wb', dir=path.parent, prefix='.mycelium-',
                                     suffix='.tmp', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            _write_record(stream, _frame(_dpapi(record), _WINDOWS_MAGIC))
            stream.close()
            flags = _MOVEFILE_WRITE_THROUGH | (_MOVEFILE_REPLACE_EXISTING if replace else 0)
            if not _kernel.MoveFileExW(str(temporary), str(path), flags):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            stream.close()
            temporary.unlink(missing_ok=True)


def _load_windows(path):
    _check_windows_directory(path.parent)
    handle = _kernel.CreateFileW(str(path), _GENERIC_READ, _FILE_SHARE_ALL, None,
                                 _OPEN_EXISTING, _FILE_FLAG_OPEN_REPARSE_POINT, None)
    if handle == _INVALID_HANDLE_VALUE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _kernel.CloseHandle(handle)
        raise
    with os.fdopen(descriptor, 'rb') as stream:
        _check_file(os.fstat(stream.fileno()))
        return _dpapi(_unframe(stream.read(), _WINDOWS_MAGIC), decrypt=True)


def save(path, data, *, replace=False):
    '''Publish a JSON dict. By default an existing path raises FileExistsError.

    With replace=True, atomically supersede a valid file path or create it if
    absent. A post-publication I/O error can leave the new record visible.
    '''
    path, record = _path(path), _encode(data)
    if sys.platform == 'linux':
        _save_linux(path, record, replace)
    elif sys.platform == 'win32':
        _save_windows(path, record, replace)
    else:
        raise NotImplementedError('Credential records require Windows or Linux')


def load(path):
    '''Read a complete JSON dict or reject an invalid or unprotected record.'''
    path = _path(path)
    if sys.platform == 'linux':
        with _private_directory(path.parent) as directory:
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=directory)
            with os.fdopen(descriptor, 'rb') as stream:
                _check_file(os.fstat(stream.fileno()))
                record = stream.read()
    elif sys.platform == 'win32':
        record = _load_windows(path)
    else:
        raise NotImplementedError('Credential records require Windows or Linux')
    return _decode(record)
