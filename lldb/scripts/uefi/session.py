"""UEFIDebugSession — high-level Python API for source-level UEFI debugging.

Orchestrates:
  * LLDB's gdb-remote process plugin (transport to UEFI GDB stub)
  * ObjectFilePECOFF (PE/COFF EFI image loading)
  * NativePDB symbol plugin (MSVC PDB symbols, line tables, FPO unwind)
  * UnwindAssembly_x86 (x64 Microsoft ABI stack unwinding)

Usage::

    from uefi import UEFIDebugSession

    sess = UEFIDebugSession(
        gdb_url="connect://localhost:1234",
        efi_image_path="/build/X64/DxeCore.efi",
        pdb_search_paths=["/build/X64/DEBUG_VS2022/X64/"],
    )
    sess.connect()
    sess.load_modules_from_efi_debug_protocol()

    bp = sess.set_breakpoint("DxeMain.c", 450)
    sess.go()

    for frame in sess.backtrace():
        print(f"  #{frame.idx}  {frame.function}  {frame.file}:{frame.line}")
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

import lldb

from .module_loader import UEFIModuleLoader, ModuleInfo

# The Microsoft x64 ABI triple tells LLDB to use Windows calling conventions,
# which UEFI follows exactly (same register usage, same unwind info).
_UEFI_TRIPLE = "x86_64-pc-windows"


@dataclass
class FrameInfo:
    idx: int
    pc: int
    function: str
    file: str
    line: int
    module: str
    is_inlined: bool = False


@dataclass
class VarInfo:
    name: str
    type: str
    value: str
    location: str = ""


class UEFIDebugSession:
    """Source-level UEFI debugging session.

    Parameters
    ----------
    gdb_url:
        GDB remote URL understood by LLDB, e.g. ``connect://localhost:1234``
        or ``serial:///dev/ttyUSB0:115200``.
    efi_image_path:
        Path to the primary EFI binary (typically DxeCore.efi or your
        main UEFI application).  Used to create the LLDB target.
    pdb_search_paths:
        Directories searched for ``.pdb`` files when LLDB cannot find them
        alongside the ``.efi`` image.
    source_map:
        Optional list of ``(remote, local)`` path prefix pairs passed to
        ``settings set target.source-map``.  Useful when the build tree
        differs from the debug host.
    """

    def __init__(
        self,
        gdb_url: str,
        efi_image_path: str,
        pdb_search_paths: list[str] | None = None,
        source_map: list[tuple[str, str]] | None = None,
    ) -> None:
        self._gdb_url = gdb_url
        self._efi_image_path = efi_image_path
        self._pdb_search_paths = pdb_search_paths or []
        self._source_map = source_map or []

        self._debugger: lldb.SBDebugger = lldb.SBDebugger.Create()
        self._debugger.SetAsync(False)

        self._target: Optional[lldb.SBTarget] = None
        self._process: Optional[lldb.SBProcess] = None
        self._loader: Optional[UEFIModuleLoader] = None

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        """Create the LLDB target and connect to the GDB stub.

        Returns True on success.  Raises RuntimeError on failure.
        """
        err = lldb.SBError()

        # Create target with the PE/COFF image and the Microsoft x64 ABI triple.
        self._target = self._debugger.CreateTargetWithFileAndTargetTriple(
            self._efi_image_path, _UEFI_TRIPLE
        )
        if not self._target or not self._target.IsValid():
            raise RuntimeError(f"Failed to create LLDB target for {self._efi_image_path!r}")

        # Apply PDB search paths so NativePDB can locate symbol files.
        for sp in self._pdb_search_paths:
            self._debugger.HandleCommand(
                f'settings append target.debug-file-search-paths "{sp}"'
            )

        # Apply source path remappings.
        for remote, local in self._source_map:
            self._debugger.HandleCommand(
                f'settings append target.source-map "{remote}" "{local}"'
            )

        # Connect via gdb-remote process plugin.
        listener = self._debugger.GetListener()
        self._process = self._target.ConnectRemote(
            listener, self._gdb_url, "gdb-remote", err
        )
        if err.Fail() or not self._process or not self._process.IsValid():
            raise RuntimeError(f"Failed to connect to {self._gdb_url!r}: {err}")

        self._loader = UEFIModuleLoader(self._target, self._pdb_search_paths)
        return True

    def disconnect(self) -> None:
        if self._process and self._process.IsValid():
            self._process.Detach()
        if self._debugger:
            lldb.SBDebugger.Destroy(self._debugger)
        self._process = None
        self._target = None
        self._debugger = None

    def __enter__(self) -> "UEFIDebugSession":
        self.connect()
        return self

    def __exit__(self, *_) -> None:
        self.disconnect()

    # ------------------------------------------------------------------
    # Module loading
    # ------------------------------------------------------------------

    def load_module(
        self, image_path: str, load_addr: int, pdb_path: str = ""
    ) -> ModuleInfo | None:
        """Load a PE/COFF UEFI image at *load_addr* and attach PDB symbols.

        NativePDB activates automatically when the PDB is found.
        """
        self._require_connected()
        return self._loader.load(image_path, load_addr, pdb_path)

    def load_modules_from_efi_debug_protocol(self) -> list[ModuleInfo]:
        """Discover and load all modules visible through the EFI debug protocol.

        Reads module information from the live target (the process must be
        stopped) and calls :meth:`load_module` for each one found.
        """
        self._require_connected()
        discovered = self._loader.scan_efi_debug_protocol(self._process)
        results: list[ModuleInfo] = []
        for info in discovered:
            if info.image_path:
                loaded = self._loader.load(info.image_path, info.load_addr, info.pdb_path)
                if loaded:
                    results.append(loaded)
            else:
                results.append(info)
        return results

    def unload_module(self, info: ModuleInfo) -> None:
        self._require_connected()
        self._loader.unload(info)

    @property
    def loaded_modules(self) -> list[ModuleInfo]:
        return self._loader.loaded_modules if self._loader else []

    # ------------------------------------------------------------------
    # Execution control
    # ------------------------------------------------------------------

    def go(self) -> lldb.SBProcess:
        """Continue execution until the next stop event."""
        self._require_connected()
        err = self._process.Continue()
        if err.Fail():
            raise RuntimeError(f"Continue failed: {err}")
        return self._process

    def stop(self) -> None:
        """Interrupt the running process."""
        self._require_connected()
        self._process.Stop()

    def step_in(self, thread_idx: int = 0) -> None:
        """Step into the next source line."""
        self._get_thread(thread_idx).StepInto()

    def step_over(self, thread_idx: int = 0) -> None:
        """Step over the next source line."""
        self._get_thread(thread_idx).StepOver()

    def step_out(self, thread_idx: int = 0) -> None:
        """Step out of the current function."""
        self._get_thread(thread_idx).StepOut()

    def step_instruction(self, thread_idx: int = 0) -> None:
        """Single-step one machine instruction."""
        self._get_thread(thread_idx).StepInstruction(False)

    # ------------------------------------------------------------------
    # Breakpoints
    # ------------------------------------------------------------------

    def set_breakpoint(self, file: str, line: int) -> lldb.SBBreakpoint:
        """Set a source-level breakpoint at *file*:*line*.

        Resolved via NativePDB line tables; raises RuntimeError if no
        locations are found.
        """
        self._require_connected()
        bp = self._target.BreakpointCreateByLocation(file, line)
        if not bp.IsValid():
            raise RuntimeError(f"Failed to create breakpoint at {file}:{line}")
        return bp

    def set_breakpoint_by_name(self, name: str) -> lldb.SBBreakpoint:
        """Set a breakpoint on the function *name* (may include module prefix)."""
        self._require_connected()
        bp = self._target.BreakpointCreateByName(name)
        if not bp.IsValid():
            raise RuntimeError(f"Failed to create breakpoint on {name!r}")
        return bp

    def set_breakpoint_by_address(self, addr: int) -> lldb.SBBreakpoint:
        """Set a breakpoint at a specific virtual address."""
        self._require_connected()
        bp = self._target.BreakpointCreateByAddress(addr)
        if not bp.IsValid():
            raise RuntimeError(f"Failed to create breakpoint at 0x{addr:x}")
        return bp

    def delete_breakpoint(self, bp: lldb.SBBreakpoint) -> None:
        self._require_connected()
        self._target.BreakpointDelete(bp.GetID())

    def list_breakpoints(self) -> list[lldb.SBBreakpoint]:
        self._require_connected()
        return [self._target.GetBreakpointAtIndex(i)
                for i in range(self._target.GetNumBreakpoints())]

    # ------------------------------------------------------------------
    # Stack walk
    # ------------------------------------------------------------------

    def backtrace(self, thread_idx: int = 0) -> list[FrameInfo]:
        """Return the full call stack for *thread_idx*.

        Frame unwinding uses LLDB's existing x64 UnwindAssembly plugin plus
        the PDB FPO/unwind data provided by NativePDB — no custom unwinding.
        """
        self._require_connected()
        thread = self._get_thread(thread_idx)
        frames: list[FrameInfo] = []
        for i in range(thread.GetNumFrames()):
            frame = thread.GetFrameAtIndex(i)
            le = frame.GetLineEntry()
            frames.append(FrameInfo(
                idx=i,
                pc=frame.GetPC(),
                function=frame.GetFunctionName() or "??",
                file=le.GetFileSpec().GetFilename() if le.IsValid() else "",
                line=le.GetLine() if le.IsValid() else 0,
                module=(frame.GetModule().GetFileSpec().GetFilename()
                        if frame.GetModule().IsValid() else ""),
                is_inlined=frame.IsInlined(),
            ))
        return frames

    # ------------------------------------------------------------------
    # Variable inspection
    # ------------------------------------------------------------------

    def get_locals(self, frame_idx: int = 0, thread_idx: int = 0) -> list[VarInfo]:
        """Return local variables in *frame_idx* of *thread_idx*.

        Variable values and types come from the NativePDB CodeView type info
        and location expressions (register-relative, register, global).
        """
        self._require_connected()
        frame = self._get_frame(thread_idx, frame_idx)
        return self._collect_vars(
            frame.GetVariables(
                True,   # arguments
                True,   # locals
                False,  # statics
                False,  # in-scope only
            )
        )

    def get_variable(self, name: str, frame_idx: int = 0, thread_idx: int = 0) -> VarInfo | None:
        """Look up a named variable in *frame_idx*."""
        self._require_connected()
        frame = self._get_frame(thread_idx, frame_idx)
        val = frame.FindVariable(name)
        if not val.IsValid():
            # Try expressions (global search)
            val = frame.EvaluateExpression(name)
        if not val.IsValid():
            return None
        return self._var_from_sb(val)

    def evaluate(self, expr: str, frame_idx: int = 0, thread_idx: int = 0) -> str:
        """Evaluate an expression in the context of *frame_idx* and return the result string."""
        self._require_connected()
        frame = self._get_frame(thread_idx, frame_idx)
        val = frame.EvaluateExpression(expr)
        if val.GetError().Fail():
            raise RuntimeError(f"Expression error: {val.GetError()}")
        return val.GetValue() or val.GetSummary() or str(val)

    def read_memory(self, addr: int, size: int) -> bytes:
        """Read *size* bytes from target memory at *addr*."""
        self._require_connected()
        err = lldb.SBError()
        data = self._process.ReadMemory(addr, size, err)
        if err.Fail():
            raise RuntimeError(f"ReadMemory(0x{addr:x}, {size}) failed: {err}")
        return bytes(data)

    def write_memory(self, addr: int, data: bytes) -> int:
        """Write *data* to target memory at *addr*. Returns bytes written."""
        self._require_connected()
        err = lldb.SBError()
        written = self._process.WriteMemory(addr, data, err)
        if err.Fail():
            raise RuntimeError(f"WriteMemory(0x{addr:x}) failed: {err}")
        return written

    # ------------------------------------------------------------------
    # Register access
    # ------------------------------------------------------------------

    def get_registers(self, frame_idx: int = 0, thread_idx: int = 0) -> dict[str, int]:
        """Return a dict of register name → integer value for the given frame."""
        self._require_connected()
        frame = self._get_frame(thread_idx, frame_idx)
        regs: dict[str, int] = {}
        for reg_set in frame.GetRegisters():
            for i in range(reg_set.GetNumChildren()):
                r = reg_set.GetChildAtIndex(i)
                regs[r.GetName()] = r.GetValueAsUnsigned(0)
        return regs

    # ------------------------------------------------------------------
    # Target / process accessors
    # ------------------------------------------------------------------

    @property
    def target(self) -> lldb.SBTarget:
        self._require_connected()
        return self._target

    @property
    def process(self) -> lldb.SBProcess:
        self._require_connected()
        return self._process

    @property
    def debugger(self) -> lldb.SBDebugger:
        return self._debugger

    def is_connected(self) -> bool:
        return (
            self._process is not None
            and self._process.IsValid()
            and self._process.GetState() != lldb.eStateDetached
            and self._process.GetState() != lldb.eStateExited
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _require_connected(self) -> None:
        if not self.is_connected():
            raise RuntimeError("Not connected — call connect() first")

    def _get_thread(self, thread_idx: int) -> lldb.SBThread:
        t = self._process.GetThreadAtIndex(thread_idx)
        if not t.IsValid():
            raise IndexError(f"thread {thread_idx} not found")
        return t

    def _get_frame(self, thread_idx: int, frame_idx: int) -> lldb.SBFrame:
        thread = self._get_thread(thread_idx)
        frame = thread.GetFrameAtIndex(frame_idx)
        if not frame.IsValid():
            raise IndexError(f"frame {frame_idx} not found in thread {thread_idx}")
        return frame

    @staticmethod
    def _collect_vars(sb_vals: lldb.SBValueList) -> list[VarInfo]:
        result: list[VarInfo] = []
        for i in range(sb_vals.GetSize()):
            result.append(UEFIDebugSession._var_from_sb(sb_vals.GetValueAtIndex(i)))
        return result

    @staticmethod
    def _var_from_sb(val: lldb.SBValue) -> VarInfo:
        type_name = val.GetTypeName() or ""
        value_str = val.GetValue() or val.GetSummary() or ""
        location = val.GetLocation() or ""
        return VarInfo(
            name=val.GetName() or "",
            type=type_name,
            value=value_str,
            location=location,
        )
