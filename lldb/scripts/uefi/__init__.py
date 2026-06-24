"""UEFI/BIOS source-level debug API for LLDB.

Provides a Python interface for debugging UEFI firmware compiled with MSVC
(PDB symbol files) over a GDB stub connection.  Relies entirely on LLDB's
existing C++ plugins:

* ``gdb-remote``  — transport to UEFI GDB stub (Intel UDK SourceLevelDebugPkg)
* ``ObjectFilePECOFF`` — load PE/COFF EFI images
* ``NativePDB``   — parse MSVC PDB symbols, line tables, FPO/unwind data
* ``UnwindAssembly_x86`` — x64 Microsoft ABI stack unwinding

Quick start::

    from uefi import UEFIDebugSession

    with UEFIDebugSession(
        gdb_url="connect://localhost:1234",
        efi_image_path="/build/X64/DxeCore.efi",
        pdb_search_paths=["/build/X64/DEBUG_VS2022/X64/"],
    ) as sess:
        sess.load_modules_from_efi_debug_protocol()
        sess.set_breakpoint("DxeMain.c", 450)
        sess.go()
        for frame in sess.backtrace():
            print(frame)

Interactive LLDB commands::

    (lldb) command script import /path/to/lldb/scripts/uefi/commands.py
    (lldb) uefi modules
    (lldb) uefi status 0x8000000000000002
    (lldb) uefi backtrace
"""

from .session import UEFIDebugSession, FrameInfo, VarInfo
from .module_loader import UEFIModuleLoader, ModuleInfo
from .efi_types import decode_status, lookup_guid, format_guid, memory_type_name

__all__ = [
    "UEFIDebugSession",
    "FrameInfo",
    "VarInfo",
    "UEFIModuleLoader",
    "ModuleInfo",
    "decode_status",
    "lookup_guid",
    "format_guid",
    "memory_type_name",
]
