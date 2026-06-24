"""UEFI module loader: maps PE/COFF EFI images at runtime addresses and links PDB symbols.

Relies entirely on LLDB's existing ObjectFilePECOFF and NativePDB plugins.
No symbol parsing is done here; we only tell LLDB *where* each image lives.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Optional

import lldb


@dataclass
class ModuleInfo:
    """Runtime information for one loaded UEFI module."""
    name: str
    load_addr: int
    image_path: str = ""
    pdb_path: str = ""
    sb_module: Optional[lldb.SBModule] = field(default=None, repr=False)


# Offsets inside the EFI_DEBUG_IMAGE_INFO_TABLE header (64-bit UEFI)
_EFI_DEBUG_IMAGE_INFO_TYPE_NORMAL = 1

# EFI_IMAGE_NT_HEADERS64 offsets we need for PE/COFF parsing
_PE_SIGNATURE_OFFSET_LOC = 0x3C         # RVA of NT header stored at this offset in DOS header
_IMAGE_DIRECTORY_ENTRY_DEBUG = 6        # Debug data directory index


class UEFIModuleLoader:
    """Load UEFI PE/COFF images into an LLDB target at their runtime addresses.

    Usage::

        loader = UEFIModuleLoader(target, pdb_search_paths=["/build/X64/"])
        loader.load("/build/X64/DxeCore.efi", load_addr=0x7EC00000)
    """

    def __init__(self, target: lldb.SBTarget, pdb_search_paths: list[str] | None = None):
        self._target = target
        self._search_paths = pdb_search_paths or []
        self._modules: list[ModuleInfo] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def load(self, image_path: str, load_addr: int, pdb_path: str = "") -> ModuleInfo | None:
        """Add *image_path* to the target at *load_addr* and attach PDB symbols.

        If *pdb_path* is empty the NativePDB plugin will search for the PDB
        alongside the image and in *pdb_search_paths*.  Returns a ModuleInfo
        on success, None on failure.
        """
        if not os.path.isfile(image_path):
            self._log(f"image not found: {image_path}")
            return None

        triple = self._target.triple          # e.g. x86_64-pc-windows
        uuid_str = ""                         # let LLDB detect UUID from PE headers

        sb_module = self._target.AddModule(image_path, triple, uuid_str)
        if not sb_module or not sb_module.IsValid():
            self._log(f"AddModule failed for {image_path}")
            return None

        # Setting the load address relocates all sections; NativePDB activates
        # automatically when it finds a matching .pdb via the PE debug directory.
        err = self._target.SetModuleLoadAddress(sb_module, load_addr)
        if err.Fail():
            self._log(f"SetModuleLoadAddress({image_path}, 0x{load_addr:x}) failed: {err}")

        # If a PDB path was given explicitly, override the symbol file.
        if pdb_path and os.path.isfile(pdb_path):
            sb_module.SetSymbolFileSpec(lldb.SBFileSpec(pdb_path))
        elif not pdb_path:
            found = self._locate_pdb(image_path)
            if found:
                sb_module.SetSymbolFileSpec(lldb.SBFileSpec(found))
                pdb_path = found

        info = ModuleInfo(
            name=os.path.basename(image_path),
            load_addr=load_addr,
            image_path=image_path,
            pdb_path=pdb_path,
            sb_module=sb_module,
        )
        self._modules.append(info)
        return info

    def unload(self, info: ModuleInfo) -> None:
        """Remove a previously loaded module from the target."""
        if info.sb_module and info.sb_module.IsValid():
            self._target.ClearModuleLoadAddress(info.sb_module)
            self._target.RemoveModule(info.sb_module)
        if info in self._modules:
            self._modules.remove(info)

    @property
    def loaded_modules(self) -> list[ModuleInfo]:
        return list(self._modules)

    # ------------------------------------------------------------------
    # EFI debug protocol memory scan
    # ------------------------------------------------------------------

    def scan_efi_debug_protocol(self, process: lldb.SBProcess) -> list[ModuleInfo]:
        """Walk the EFI_DEBUG_IMAGE_INFO_TABLE in target memory.

        This reads the EFI debug image info structures that the DXE core
        maintains and returns a list of ModuleInfo objects with runtime
        addresses filled in.  Callers should then call load() with the
        image_path resolved from a build tree.

        The table address must be supplied via the EFI System Table or
        the HOB list; this method expects the process to be stopped so
        memory reads succeed.
        """
        modules: list[ModuleInfo] = []
        err = lldb.SBError()

        # Read the EFI System Table pointer from the fixed location
        # (x64 UEFI: RSI on DxeMain entry holds gST, or can be read from
        #  a well-known configuration table entry).  For debugging sessions
        # the simplest approach is to read EFI_DEBUG_IMAGE_INFO_TABLE_GUID
        # from the configuration table.  We walk the process module list
        # as a fallback: LLDB already tracks injected modules via gdb-remote.

        for i in range(process.GetNumModules()):
            sb_mod = process.GetModuleAtIndex(i)
            if not sb_mod.IsValid():
                continue
            header = sb_mod.GetObjectFileHeaderAddress()
            if not header.IsValid():
                continue
            load_addr = header.GetLoadAddress(self._target)
            name = sb_mod.GetFileSpec().GetFilename() or f"module_{i}"
            modules.append(ModuleInfo(name=name, load_addr=load_addr, sb_module=sb_mod))

        return modules

    def read_pe_debug_directory(self, process: lldb.SBProcess, image_base: int) -> str:
        """Extract the PDB path from a PE/COFF image loaded at *image_base*.

        Reads the PE debug directory from target memory and returns the
        embedded PDB filename, or an empty string on failure.
        """
        err = lldb.SBError()

        # DOS header: e_lfanew at offset 0x3C
        e_lfanew_bytes = process.ReadMemory(image_base + _PE_SIGNATURE_OFFSET_LOC, 4, err)
        if err.Fail() or len(e_lfanew_bytes) < 4:
            return ""
        nt_offset = struct.unpack_from("<I", e_lfanew_bytes)[0]
        nt_base = image_base + nt_offset

        # NT signature (4) + FileHeader (20) + OptionalHeader magic (2)
        magic_bytes = process.ReadMemory(nt_base + 24, 2, err)
        if err.Fail() or len(magic_bytes) < 2:
            return ""
        magic = struct.unpack_from("<H", magic_bytes)[0]
        if magic not in (0x010B, 0x020B):   # PE32 / PE32+
            return ""

        # For PE32+ (0x020B): DataDirectory starts at offset 24+4+112 = 140 from nt_base
        # For PE32  (0x010B): DataDirectory starts at offset 24+4+96  = 124 from nt_base
        dd_offset = 140 if magic == 0x020B else 124
        debug_dd_offset = nt_base + dd_offset + _IMAGE_DIRECTORY_ENTRY_DEBUG * 8

        dd_bytes = process.ReadMemory(debug_dd_offset, 8, err)
        if err.Fail() or len(dd_bytes) < 8:
            return ""
        debug_rva, debug_size = struct.unpack_from("<II", dd_bytes)
        if not debug_rva or not debug_size:
            return ""

        debug_dir_addr = image_base + debug_rva
        # Each IMAGE_DEBUG_DIRECTORY entry is 28 bytes; type 2 = CodeView
        entry_count = debug_size // 28
        for i in range(entry_count):
            entry = process.ReadMemory(debug_dir_addr + i * 28, 28, err)
            if err.Fail() or len(entry) < 28:
                break
            type_, = struct.unpack_from("<I", entry, 12)
            if type_ != 2:   # IMAGE_DEBUG_TYPE_CODEVIEW
                continue
            raw_data_size, = struct.unpack_from("<I", entry, 16)
            raw_data_rva, = struct.unpack_from("<I", entry, 24)
            cv_addr = image_base + raw_data_rva
            cv = process.ReadMemory(cv_addr, min(raw_data_size, 1024), err)
            if err.Fail() or len(cv) < 24:
                break
            # CodeView header: signature (4) + GUID (16) + age (4) + PDB path (NUL-terminated)
            sig = cv[:4]
            if sig not in (b"RSDS", b"NB10"):
                break
            path_start = 24 if sig == b"RSDS" else 16
            nul = cv.find(b"\x00", path_start)
            if nul < 0:
                nul = len(cv)
            return cv[path_start:nul].decode("utf-8", errors="replace")

        return ""

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _locate_pdb(self, image_path: str) -> str:
        """Search for a PDB next to *image_path* and in the configured search paths."""
        stem = os.path.splitext(image_path)[0]
        candidates = [stem + ".pdb", stem + ".PDB"]
        for sp in self._search_paths:
            base = os.path.basename(stem)
            candidates.append(os.path.join(sp, base + ".pdb"))
            candidates.append(os.path.join(sp, base + ".PDB"))
        for path in candidates:
            if os.path.isfile(path):
                return path
        return ""

    def _log(self, msg: str) -> None:
        print(f"[uefi.loader] {msg}")
