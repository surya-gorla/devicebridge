"""Windows DPAPI key-wrapping *preflight* for DeviceBridge.

This deliberately only wraps a disposable 32-byte test seed in-memory. It
is NOT the production Windows agent, key enrollment, a persistent keystore,
or a substitute for on-device owner consent and signed operation checks.

No subprocesses, network calls, user file paths, or third-party packages.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import re
from ctypes import wintypes

_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_DEVICE = re.compile(r"^dev_[0-9a-f]{32}$")
_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_MAX_WRAPPED = 4096


class KeyProtectionDenied(ValueError):
    """Invalid context, unavailable DPAPI, or unreadable key material."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _input_blob(data: bytes):
    # Keep the backing ctypes array alive while DPAPI reads the pointer.
    buffer = ctypes.create_string_buffer(data)
    blob = _DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    return blob, buffer


def _context_entropy(tenant: str, owner: str, device: str) -> bytes:
    if any(type(value) is not str or _ID.fullmatch(value) is None
           for value in (tenant, owner)) or (
               type(device) is not str or _DEVICE.fullmatch(device) is None
           ):
        raise KeyProtectionDenied("trusted enrollment identity required")
    # DPAPI optional entropy is an additional binding, not an authentication
    # method. These identifiers MUST come from trusted enrollment state.
    parts = (b"devicebridge:windows-device-seed:v1", tenant.encode("ascii"),
             owner.encode("ascii"), device.encode("ascii"))
    framing = b"".join(len(p).to_bytes(4, "big") + p for p in parts)
    return hashlib.sha256(framing).digest()


def _dpapi(data: bytes, entropy: bytes, *, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise KeyProtectionDenied("Windows DPAPI is required")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    data_blob, data_buffer = _input_blob(data)
    entropy_blob, entropy_buffer = _input_blob(entropy)
    output = _DATA_BLOB()
    # Default is current-user protection, NOT CRYPTPROTECT_LOCAL_MACHINE.
    # The UI_FORBIDDEN flag prevents background key access from popping UI.
    try:
        if decrypt:
            success = crypt32.CryptUnprotectData(
                ctypes.byref(data_blob), None, ctypes.byref(entropy_blob),
                None, None, _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(output),
            )
        else:
            success = crypt32.CryptProtectData(
                ctypes.byref(data_blob), None, ctypes.byref(entropy_blob),
                None, None, _CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(output),
            )
        if not success:
            raise KeyProtectionDenied("Windows DPAPI refused this key operation")
        if output.cbData == 0 or output.cbData > _MAX_WRAPPED:
            raise KeyProtectionDenied("unexpected protected key size")
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        # DPAPI allocates output with LocalAlloc. Its plaintext buffer must
        # be wiped before free. Python's original immutable input/copies
        # cannot be guaranteed to be wiped: this is a laboratory preflight.
        if output.pbData:
            if output.cbData:
                ctypes.memset(output.pbData, 0, output.cbData)
            kernel32.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))
        # Keep source buffers alive through the native call.
        _ = (data_buffer, entropy_buffer)


def protect_test_seed(seed: bytes, tenant: str, owner: str, device: str) -> bytes:
    """Wrap one disposable 32-byte seed for the signed-in Windows user."""
    if type(seed) is not bytes or len(seed) != 32:
        raise KeyProtectionDenied("exactly 32 seed bytes required")
    return _dpapi(seed, _context_entropy(tenant, owner, device), decrypt=False)


def unprotect_test_seed(blob: bytes, tenant: str, owner: str, device: str) -> bytes:
    """Deny any wrong user/identity/entropy, tampering or malformed blob."""
    if type(blob) is not bytes or not 64 <= len(blob) <= _MAX_WRAPPED:
        raise KeyProtectionDenied("invalid protected key blob")
    key = _dpapi(blob, _context_entropy(tenant, owner, device), decrypt=True)
    if len(key) != 32:
        raise KeyProtectionDenied("invalid unprotected seed size")
    return key
