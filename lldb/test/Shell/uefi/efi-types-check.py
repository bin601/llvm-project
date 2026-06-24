"""Smoke test for uefi.efi_types — run with: python efi-types-check.py"""
# RUN: %python %s | FileCheck %s

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__),
                                 '..', '..', '..', 'scripts'))

from uefi.efi_types import decode_status, format_guid, lookup_guid, memory_type_name
import struct

# CHECK: EFI_SUCCESS
print(decode_status(0))

# CHECK: EFI_INVALID_PARAMETER
print(decode_status(0x8000000000000002))

# CHECK: EFI_NOT_FOUND
print(decode_status(0x800000000000000E))

# CHECK: EFI_WARN_UNKNOWN_GLYPH
print(decode_status(1))

# CHECK: 09576e91-6d3f-11d2-8e39-00a0c969723b
raw = struct.pack("<IHH", 0x09576e91, 0x6d3f, 0x11d2) + bytes([
    0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b
])
print(format_guid(raw))

# CHECK: EFI_DEVICE_PATH_PROTOCOL_GUID
print(lookup_guid("09576e91-6d3f-11d2-8e39-00a0c969723b"))

# CHECK: EfiConventionalMemory
print(memory_type_name(7))

# CHECK: EfiBootServicesCode
print(memory_type_name(3))
