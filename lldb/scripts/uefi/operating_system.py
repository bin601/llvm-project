"""UEFIOperatingSystem — LLDB OperatingSystem plugin for UEFI firmware.

UEFI is single-threaded per CPU.  This plugin synthesizes one OS thread per
hardware CPU visible through the GDB stub so LLDB's thread list shows
meaningful per-CPU context rather than bare GDB thread IDs.

Usage in LLDB::

    (lldb) settings set target.process.python-os-plugin-path /path/to/uefi/operating_system.py
    (lldb) process connect connect://localhost:1234

Or programmatically::

    debugger.HandleCommand(
        "settings set target.process.python-os-plugin-path " + __file__)

The class name must match exactly what LLDB looks for; the OS plugin
registration convention requires the class to be named after the module
(``UEFIOperatingSystem``) and exported at module level.
"""

from __future__ import annotations

import struct
from typing import Any

import lldb

# x64 register block layout expected by LLDB's GDB remote register context.
# Matches the order in GDBRemoteDynamicRegisterInfo for x86_64 targets.
# 18 general-purpose registers × 8 bytes = 144 bytes.
_X64_GP_REGISTER_NAMES = [
    "rax", "rbx", "rcx", "rdx",
    "rsi", "rdi", "rbp", "rsp",
    "r8",  "r9",  "r10", "r11",
    "r12", "r13", "r14", "r15",
    "rip", "rflags",
]
_X64_GP_BLOCK_SIZE = len(_X64_GP_REGISTER_NAMES) * 8   # 144 bytes


class UEFIOperatingSystem:
    """LLDB OperatingSystem plugin that exposes UEFI CPU contexts as threads.

    LLDB instantiates this class once per process stop and calls
    ``get_thread_info()`` to refresh the thread list.

    Each 'thread' corresponds to one hardware CPU (GDB thread).  Thread IDs
    use the underlying GDB thread index (1-based) so LLDB can map them back
    to the correct register context without going through the OS plugin.
    """

    def __init__(self, process: lldb.SBProcess, from_dict: dict | None = None):
        self._process = process
        # _cpu_threads: list of thread_info dicts, one per hardware CPU
        self._cpu_threads: list[dict[str, Any]] = []
        self._refresh()

    # ------------------------------------------------------------------
    # OperatingSystem plugin interface
    # ------------------------------------------------------------------

    def create_thread(self, tid: int, context: int) -> dict | None:
        """Create an OS thread on demand (called by SBProcess.CreateOSPluginThread)."""
        for t in self._cpu_threads:
            if t["tid"] == tid:
                return t
        return None

    def get_thread_info(self) -> list[dict[str, Any]]:
        """Return the list of synthetic UEFI threads (one per CPU)."""
        self._refresh()
        return self._cpu_threads

    def get_register_data(self, tid: int) -> bytes:
        """Return raw register bytes for *tid*.

        The data must match the layout described by ``get_register_info()``.
        We delegate to the underlying GDB remote thread register context so
        the x64 NativePDB unwind data works transparently.
        """
        for hw_thread in self._iter_hw_threads():
            if hw_thread.GetThreadID() == tid:
                frame = hw_thread.GetFrameAtIndex(0)
                if not frame.IsValid():
                    break
                ctx = frame.GetRegisters()
                return self._pack_gp_registers(ctx)
        return bytes(_X64_GP_BLOCK_SIZE)    # zeroes as fallback

    def get_register_info(self) -> dict:
        """Describe the x64 general-purpose register block layout."""
        sets = []
        registers = []
        for i, name in enumerate(_X64_GP_REGISTER_NAMES):
            registers.append({
                "name": name,
                "bitsize": 64,
                "offset": i * 8,
                "encoding": "uint",
                "format": "hex",
            })
        sets.append({"name": "General Purpose Registers", "registers": registers})
        return {"sets": sets}

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _refresh(self) -> None:
        """Rebuild _cpu_threads from the live process thread list."""
        self._cpu_threads = []
        for hw_thread in self._iter_hw_threads():
            tid = hw_thread.GetThreadID()
            stop_reason = hw_thread.GetStopReason()
            stop_name = self._stop_reason_name(stop_reason)
            self._cpu_threads.append({
                "tid": tid,
                "name": f"CPU-{tid}",
                "queue": "uefi",
                "state": "stopped",
                "stop_reason": stop_name,
                "core": tid - 1,    # map to 0-based GDB thread index
            })

    def _iter_hw_threads(self):
        for i in range(self._process.GetNumThreads()):
            t = self._process.GetThreadAtIndex(i)
            if t.IsValid():
                yield t

    def _pack_gp_registers(self, register_sets: lldb.SBValueList) -> bytes:
        """Pack x64 general-purpose registers into a flat byte array."""
        values: dict[str, int] = {}
        for reg_set in register_sets:
            for j in range(reg_set.GetNumChildren()):
                reg = reg_set.GetChildAtIndex(j)
                values[reg.GetName()] = reg.GetValueAsUnsigned(0)

        out = bytearray(_X64_GP_BLOCK_SIZE)
        for i, name in enumerate(_X64_GP_REGISTER_NAMES):
            val = values.get(name, 0)
            struct.pack_into("<Q", out, i * 8, val & 0xFFFFFFFFFFFFFFFF)
        return bytes(out)

    @staticmethod
    def _stop_reason_name(reason: int) -> str:
        mapping = {
            lldb.eStopReasonBreakpoint: "breakpoint",
            lldb.eStopReasonTrace: "trace",
            lldb.eStopReasonSignal: "signal",
            lldb.eStopReasonException: "exception",
            lldb.eStopReasonExec: "exec",
            lldb.eStopReasonNone: "none",
        }
        return mapping.get(reason, "none")
