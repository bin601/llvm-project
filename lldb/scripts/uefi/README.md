# UEFI BIOS Python Debug API for LLDB

A Python package that enables **source-level debugging of UEFI firmware** compiled with the
MSVC toolchain (PDB symbol files) over a GDB stub connection.

All heavy lifting is delegated to existing LLDB C++ plugins:

| Plugin | Role |
|---|---|
| `gdb-remote` (ProcessGDBRemote) | Transport to UEFI GDB stub |
| `ObjectFilePECOFF` | Load PE/COFF `.efi` images |
| `NativePDB` (SymbolFileNativePDB) | Parse MSVC PDB symbols, line tables, FPO unwind |
| `PECallFrameInfo` | Win64 EH stack unwinding from `.pdata` section |
| `UnwindAssembly_x86` | x64 prologue analysis fallback |

## Requirements

- LLDB built from this source tree (Python bindings must be available)
- UEFI firmware compiled with MSVC or clang-cl with `/Zi` or `/Z7` (CodeView debug info)
- PDB symbol files for each EFI module
- A GDB stub on the target side: Intel UDK `SourceLevelDebugPkg`, QEMU `-s`, or similar

## Quick Start

### Interactive (inside LLDB)

```
(lldb) command script import /path/to/lldb/scripts/uefi/commands.py
(lldb) uefi modules
(lldb) uefi status 0x8000000000000002
(lldb) uefi backtrace
(lldb) uefi guid 09576e91-6d3f-11d2-8e39-00a0c969723b
```

### Scripted

```python
from uefi import UEFIDebugSession

with UEFIDebugSession(
    gdb_url="connect://localhost:1234",
    efi_image_path="/build/X64/DxeCore.efi",
    pdb_search_paths=["/build/X64/DEBUG_VS2022/X64/"],
    source_map=[("d:\\build", "/local/src")],
) as sess:
    # Auto-discover all loaded EFI modules and attach PDB symbols
    sess.load_modules_from_efi_debug_protocol()

    # Source-level breakpoint (resolved via NativePDB line tables)
    bp = sess.set_breakpoint("DxeMain.c", 450)
    sess.go()

    # x64 stack walk (Win64 EH unwind via PECallFrameInfo + NativePDB FPO data)
    for frame in sess.backtrace():
        print(f"  #{frame.idx:<3}  0x{frame.pc:016x}  {frame.function}")
        if frame.file:
            print(f"              at {frame.file}:{frame.line}")

    # Variable inspection (CodeView location expressions via NativePDB)
    for var in sess.get_locals():
        print(f"  {var.name}: {var.type} = {var.value}")
```

### OS Plugin (per-CPU thread synthesis)

```
(lldb) settings set target.process.python-os-plugin-path \
    /path/to/lldb/scripts/uefi/operating_system.py
(lldb) process connect connect://localhost:1234
```

### Load module addresses from a UDK debug log

```
(lldb) command script import /path/to/lldb/scripts/uefi/commands.py
(lldb) uefi load-map /path/to/uefi-debug.log
```

## Module Structure

```
lldb/scripts/uefi/
├── __init__.py           # Package exports
├── session.py            # UEFIDebugSession — main entry point
├── module_loader.py      # UEFIModuleLoader — PE/COFF + PDB address mapping
├── efi_types.py          # EFI_STATUS, GUID tables, memory types
├── commands.py           # LLDB command extensions (uefi <subcommand>)
└── operating_system.py   # UEFIOperatingSystem — OS plugin (per-CPU threads)
```

## UEFI Stack Unwinding

UEFI uses the **Microsoft x64 ABI** throughout (SEC → PEI → DXE). LLDB's existing
`PECallFrameInfo` class reads the `.pdata` section of each PE/COFF image and produces
`UnwindPlan` objects from the Win64 EH unwind codes. The `NativePDB` plugin additionally
provides FPO program expressions for functions where the frame pointer is omitted.

No custom unwinding code is needed in the Python layer. Once a module is loaded via
`UEFIModuleLoader.load()` with a correct base address and matching PDB file, stack
unwinding works automatically.

## EFI_STATUS Codes

```python
from uefi.efi_types import decode_status
print(decode_status(0x8000000000000002))   # → EFI_INVALID_PARAMETER
print(decode_status(0))                     # → EFI_SUCCESS
```

## Known EFI Protocol GUIDs

```python
from uefi.efi_types import lookup_guid
print(lookup_guid("09576e91-6d3f-11d2-8e39-00a0c969723b"))
# → EFI_DEVICE_PATH_PROTOCOL_GUID
```

## LLDB Commands Reference

| Command | Description |
|---|---|
| `uefi modules` | List all loaded EFI modules with runtime addresses |
| `uefi status 0x8000...` | Decode EFI_STATUS to symbolic name |
| `uefi guid <guid>` | Look up protocol name for a GUID |
| `uefi backtrace` | Pretty-print x64 call stack with source locations |
| `uefi load-map <file>` | Load module addresses from UDK debug log |
| `uefi memory-type <n>` | Decode EFI memory type integer |

## Testing

Run the efi_types smoke test:

```bash
python lldb/test/Shell/uefi/efi-types-check.py
```

Run the full API test suite (requires LLDB Python bindings):

```bash
python -m pytest lldb/test/API/functionalities/uefi/TestUEFIModuleLoader.py -v
```

Or via the LLDB test harness:

```bash
lldb-dotest -p TestUEFIModuleLoader lldb/test/API/functionalities/uefi/
```
