"""Tests for uefi.module_loader and uefi.efi_types using a mock GDB stub."""

import os
import sys
import struct
import tempfile
import unittest

import lldb
from lldbsuite.test.lldbtest import TestBase
from lldbsuite.test.decorators import no_debug_info_test
from lldbsuite.test.gdbclientutils import MockGDBServerResponder
from lldbsuite.test.lldbgdbclient import GDBRemoteTestBase

# Make the uefi package importable from the scripts directory.
_SCRIPTS_DIR = os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "scripts")
)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from uefi.efi_types import decode_status, format_guid, lookup_guid, memory_type_name


# ---------------------------------------------------------------------------
# efi_types unit tests (no LLDB connection required)
# ---------------------------------------------------------------------------

class TestEFITypes(unittest.TestCase):
    def test_decode_status_success(self):
        self.assertEqual(decode_status(0), "EFI_SUCCESS")

    def test_decode_status_error(self):
        self.assertEqual(decode_status(0x8000000000000002), "EFI_INVALID_PARAMETER")
        self.assertEqual(decode_status(0x800000000000000E), "EFI_NOT_FOUND")

    def test_decode_status_warning(self):
        self.assertEqual(decode_status(0x0000000000000001), "EFI_WARN_UNKNOWN_GLYPH")

    def test_decode_status_unknown_error(self):
        result = decode_status(0x80000000DEADBEEF)
        self.assertIn("EFI_ERROR", result)

    def test_format_guid_roundtrip(self):
        # Known GUID: EFI_DEVICE_PATH_PROTOCOL_GUID
        # {09576e91-6d3f-11d2-8e39-00a0c969723b}
        raw = struct.pack("<IHH", 0x09576e91, 0x6d3f, 0x11d2) + bytes([
            0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b
        ])
        result = format_guid(raw)
        self.assertEqual(result, "09576e91-6d3f-11d2-8e39-00a0c969723b")

    def test_format_guid_wrong_length(self):
        with self.assertRaises(ValueError):
            format_guid(b"\x00" * 15)

    def test_lookup_guid_known(self):
        result = lookup_guid("09576e91-6d3f-11d2-8e39-00a0c969723b")
        self.assertEqual(result, "EFI_DEVICE_PATH_PROTOCOL_GUID")

    def test_lookup_guid_unknown(self):
        result = lookup_guid("deadbeef-0000-0000-0000-000000000000")
        self.assertIn("deadbeef", result)

    def test_memory_type_name(self):
        self.assertEqual(memory_type_name(7), "EfiConventionalMemory")
        self.assertEqual(memory_type_name(3), "EfiBootServicesCode")
        result = memory_type_name(99)
        self.assertIn("99", result)


# ---------------------------------------------------------------------------
# LLDB GDB-remote integration tests
# ---------------------------------------------------------------------------

class UEFIGDBResponder(MockGDBServerResponder):
    """Minimal GDB stub responder simulating a UEFI debug agent on x86_64."""

    # x64 register descriptions (abbreviated: rax, rsp, rip, rflags)
    _REGISTERS = [
        "name:rax;bitsize:64;offset:0;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:0;dwarf:0;",
        "name:rbx;bitsize:64;offset:8;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:3;dwarf:3;",
        "name:rcx;bitsize:64;offset:16;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:2;dwarf:2;generic:arg4;",
        "name:rdx;bitsize:64;offset:24;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:1;dwarf:1;generic:arg3;",
        "name:rsi;bitsize:64;offset:32;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:4;dwarf:4;generic:arg2;",
        "name:rdi;bitsize:64;offset:40;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:5;dwarf:5;generic:arg1;",
        "name:rbp;bitsize:64;offset:48;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:6;dwarf:6;generic:fp;",
        "name:rsp;bitsize:64;offset:56;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:7;dwarf:7;generic:sp;",
        "name:r8;bitsize:64;offset:64;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:8;dwarf:8;",
        "name:r9;bitsize:64;offset:72;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:9;dwarf:9;",
        "name:r10;bitsize:64;offset:80;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:10;dwarf:10;",
        "name:r11;bitsize:64;offset:88;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:11;dwarf:11;",
        "name:r12;bitsize:64;offset:96;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:12;dwarf:12;",
        "name:r13;bitsize:64;offset:104;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:13;dwarf:13;",
        "name:r14;bitsize:64;offset:112;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:14;dwarf:14;",
        "name:r15;bitsize:64;offset:120;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:15;dwarf:15;",
        "name:rip;bitsize:64;offset:128;encoding:uint;format:hex;"
        "set:General Purpose Registers;ehframe:16;dwarf:16;generic:pc;",
        "name:rflags;bitsize:64;offset:136;encoding:uint;format:hex;"
        "set:General Purpose Registers;",
    ]

    def qRegisterInfo(self, num):
        try:
            return self._REGISTERS[num]
        except IndexError:
            return "E45"

    def readRegisters(self):
        # 18 registers × 8 bytes each = 144 bytes, all zero
        return "00" * 144

    def readRegister(self, register):
        return "00" * 8

    def qProcessInfo(self):
        return "pid:1;ptrsize:8;endian:little;triple:x86_64-unknown-windows;"

    def qfThreadInfo(self):
        return "m1"

    def qsThreadInfo(self):
        return "l"

    def qC(self):
        return "QCp1.1"

    def haltReason(self):
        return "T05thread:1;"

    def cont(self):
        return "T05thread:1;"

    def readMemory(self, addr, length):
        return "00" * length


class TestUEFIGDBConnection(GDBRemoteTestBase):
    """Test that a target connects to the mock UEFI GDB stub."""

    mydir = os.path.join("API", "functionalities", "uefi")

    @no_debug_info_test
    def test_connect_to_uefi_stub(self):
        """LLDB can connect to a simulated UEFI GDB stub."""
        self.server.responder = UEFIGDBResponder()
        target = self.dbg.CreateTargetWithFileAndTargetTriple("", "x86_64-pc-windows")
        self.assertTrue(target.IsValid(), "target must be valid")

        listener = self.dbg.GetListener()
        err = lldb.SBError()
        process = target.ConnectRemote(
            listener, self.connect_url, "gdb-remote", err
        )
        self.assertSuccess(err, "connection must succeed")
        self.assertTrue(process.IsValid(), "process must be valid")

    @no_debug_info_test
    def test_thread_count(self):
        """Mock UEFI stub exposes at least one thread."""
        self.server.responder = UEFIGDBResponder()
        target = self.dbg.CreateTargetWithFileAndTargetTriple("", "x86_64-pc-windows")
        err = lldb.SBError()
        process = target.ConnectRemote(
            self.dbg.GetListener(), self.connect_url, "gdb-remote", err
        )
        self.assertSuccess(err)
        self.assertGreater(process.GetNumThreads(), 0, "must have at least one thread")

    @no_debug_info_test
    def test_read_memory(self):
        """Memory reads from mock stub return bytes without error."""
        self.server.responder = UEFIGDBResponder()
        target = self.dbg.CreateTargetWithFileAndTargetTriple("", "x86_64-pc-windows")
        err = lldb.SBError()
        process = target.ConnectRemote(
            self.dbg.GetListener(), self.connect_url, "gdb-remote", err
        )
        self.assertSuccess(err)
        read_err = lldb.SBError()
        data = process.ReadMemory(0x1000, 16, read_err)
        self.assertSuccess(read_err, "memory read must succeed")
        self.assertEqual(len(data), 16)


if __name__ == "__main__":
    unittest.main()
