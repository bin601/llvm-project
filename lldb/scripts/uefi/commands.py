"""UEFI LLDB command extensions.

Registers the top-level ``uefi`` multi-word command and its subcommands.

Load via::

    (lldb) command script import /path/to/uefi/commands.py

or::

    import uefi.commands
    uefi.commands.install(debugger)
"""

from __future__ import annotations

import shlex
from typing import Any

import lldb

from .efi_types import decode_status, lookup_guid, memory_type_name, format_guid


# ---------------------------------------------------------------------------
# Base class for uefi sub-commands
# ---------------------------------------------------------------------------

class _UEFISubCommand:
    """Thin base that handles help text and argument parsing."""

    help_string: str = ""
    syntax: str = ""

    def __init__(self, debugger: lldb.SBDebugger, _unused: dict) -> None:
        self._debugger = debugger

    def get_short_help(self) -> str:
        return self.help_string

    def get_long_help(self) -> str:
        return f"{self.help_string}\n\nSyntax: {self.syntax}"

    # Subclasses implement this
    def __call__(
        self,
        debugger: lldb.SBDebugger,
        command: str,
        exe_ctx: lldb.SBExecutionContext,
        result: lldb.SBCommandReturnObject,
    ) -> None:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# uefi modules
# ---------------------------------------------------------------------------

class UEFIModulesCommand(_UEFISubCommand):
    help_string = "List UEFI modules currently loaded in the target."
    syntax = "uefi modules"

    def __call__(self, debugger, command, exe_ctx, result):
        target = exe_ctx.GetTarget()
        if not target.IsValid():
            result.SetError("no target")
            return
        lines = [f"{'Address':>18}  {'Size':>8}  Name"]
        lines.append("-" * 60)
        for i in range(target.GetNumModules()):
            mod = target.GetModuleAtIndex(i)
            if not mod.IsValid():
                continue
            name = mod.GetFileSpec().GetFilename() or "<unknown>"
            # Sum of section sizes as a proxy for image size
            total = 0
            for si in range(mod.GetNumSections()):
                sec = mod.GetSectionAtIndex(si)
                total += sec.GetByteSize()
            hdr = mod.GetObjectFileHeaderAddress()
            addr = hdr.GetLoadAddress(target) if hdr.IsValid() else 0
            lines.append(f"  0x{addr:016x}  {total:>8}  {name}")
        result.AppendMessage("\n".join(lines))


# ---------------------------------------------------------------------------
# uefi status
# ---------------------------------------------------------------------------

class UEFIStatusCommand(_UEFISubCommand):
    help_string = "Decode an EFI_STATUS value to its symbolic name."
    syntax = "uefi status <hex-value>"

    def __call__(self, debugger, command, exe_ctx, result):
        args = shlex.split(command)
        if not args:
            result.SetError("usage: uefi status <hex-value>")
            return
        try:
            val = int(args[0], 0)
        except ValueError:
            result.SetError(f"invalid value: {args[0]!r}")
            return
        name = decode_status(val)
        result.AppendMessage(f"0x{val:016x}  →  {name}")


# ---------------------------------------------------------------------------
# uefi guid
# ---------------------------------------------------------------------------

class UEFIGuidCommand(_UEFISubCommand):
    help_string = "Look up an EFI GUID against the known protocol GUID table."
    syntax = "uefi guid <xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx | 0xNN...>"

    def __call__(self, debugger, command, exe_ctx, result):
        args = shlex.split(command)
        if not args:
            result.SetError("usage: uefi guid <guid-string>")
            return
        guid_str = args[0].strip("{}")
        name = lookup_guid(guid_str)
        if name == guid_str.lower():
            result.AppendMessage(f"{guid_str}  →  (unknown protocol)")
        else:
            result.AppendMessage(f"{guid_str}  →  {name}")


# ---------------------------------------------------------------------------
# uefi backtrace
# ---------------------------------------------------------------------------

class UEFIBacktraceCommand(_UEFISubCommand):
    help_string = "Pretty-print the UEFI call stack with module names and source locations."
    syntax = "uefi backtrace [thread-index]"

    def __call__(self, debugger, command, exe_ctx, result):
        process = exe_ctx.GetProcess()
        if not process or not process.IsValid():
            result.SetError("no live process")
            return
        args = shlex.split(command)
        thread_idx = int(args[0]) if args else 0
        thread = process.GetThreadAtIndex(thread_idx)
        if not thread.IsValid():
            result.SetError(f"thread {thread_idx} not found")
            return

        lines = [f"UEFI backtrace for {thread.GetName() or f'thread {thread_idx}'}:"]
        for fi in range(thread.GetNumFrames()):
            frame = thread.GetFrameAtIndex(fi)
            pc = frame.GetPC()
            func = frame.GetFunctionName() or "??"
            le = frame.GetLineEntry()
            if le.IsValid():
                src = f"{le.GetFileSpec().GetFilename()}:{le.GetLine()}"
            else:
                src = ""
            mod = frame.GetModule()
            mod_name = mod.GetFileSpec().GetFilename() if mod.IsValid() else ""
            parts = [f"  #{fi:<3}  0x{pc:016x}  {func}"]
            if mod_name:
                parts.append(f"[{mod_name}]")
            if src:
                parts.append(f"at {src}")
            lines.append("  ".join(parts))
        result.AppendMessage("\n".join(lines))


# ---------------------------------------------------------------------------
# uefi load-map
# ---------------------------------------------------------------------------

class UEFILoadMapCommand(_UEFISubCommand):
    help_string = "Load UEFI module addresses from a UDK debug log or .map file."
    syntax = "uefi load-map <file>"

    def __call__(self, debugger, command, exe_ctx, result):
        args = shlex.split(command)
        if not args:
            result.SetError("usage: uefi load-map <file>")
            return
        path = args[0]
        try:
            entries = _parse_load_map(path)
        except Exception as exc:
            result.SetError(f"failed to parse {path!r}: {exc}")
            return
        if not entries:
            result.AppendMessage(f"no entries found in {path!r}")
            return
        target = exe_ctx.GetTarget()
        loaded = []
        for name, addr in entries:
            # Search for a matching module already in the target and set its address
            mod = target.FindModule(lldb.SBFileSpec(name))
            if mod.IsValid():
                target.SetModuleLoadAddress(mod, addr)
                loaded.append(f"  0x{addr:016x}  {name}")
            else:
                loaded.append(f"  0x{addr:016x}  {name}  (module not in target)")
        result.AppendMessage(f"Processed {len(entries)} entries:\n" + "\n".join(loaded))


def _parse_load_map(path: str) -> list[tuple[str, int]]:
    """Parse a simple UDK debug-agent log or .map file.

    Supports two formats:
      1. UDK SourceLevelDebugPkg log lines like:
            Loading PEIM at 0x00007F654000 EntryPoint=0x00007F6540E8 DxeCore.efi
      2. Simple two-column whitespace-separated: <hex-addr> <name>
    """
    import re
    entries: list[tuple[str, int]] = []
    udk_re = re.compile(
        r"Loading\s+\w+\s+at\s+(0x[0-9a-fA-F]+).*?(\S+\.efi)", re.IGNORECASE
    )
    simple_re = re.compile(r"^(0x[0-9a-fA-F]+|\d+)\s+(\S+)")
    with open(path) as fh:
        for line in fh:
            m = udk_re.search(line)
            if m:
                entries.append((m.group(2), int(m.group(1), 16)))
                continue
            m = simple_re.match(line.strip())
            if m:
                entries.append((m.group(2), int(m.group(1), 0)))
    return entries


# ---------------------------------------------------------------------------
# uefi memory-type
# ---------------------------------------------------------------------------

class UEFIMemoryTypeCommand(_UEFISubCommand):
    help_string = "Decode an EFI memory type integer to its symbolic name."
    syntax = "uefi memory-type <integer>"

    def __call__(self, debugger, command, exe_ctx, result):
        args = shlex.split(command)
        if not args:
            result.SetError("usage: uefi memory-type <integer>")
            return
        try:
            val = int(args[0], 0)
        except ValueError:
            result.SetError(f"invalid value: {args[0]!r}")
            return
        result.AppendMessage(f"{val}  →  {memory_type_name(val)}")


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

_SUBCOMMANDS: dict[str, type] = {
    "modules":     UEFIModulesCommand,
    "status":      UEFIStatusCommand,
    "guid":        UEFIGuidCommand,
    "backtrace":   UEFIBacktraceCommand,
    "load-map":    UEFILoadMapCommand,
    "memory-type": UEFIMemoryTypeCommand,
}


def install(debugger: lldb.SBDebugger) -> None:
    """Register all uefi sub-commands with *debugger*."""
    ci = debugger.GetCommandInterpreter()
    # Create the top-level 'uefi' multi-word command container
    ci.AddMultiwordCommand("uefi", "UEFI/BIOS firmware debug utilities")
    for name, cls in _SUBCOMMANDS.items():
        fqn = f"{cls.__module__}.{cls.__qualname__}"
        debugger.HandleCommand(
            f"command script add -c {fqn} uefi {name}"
        )


def __lldb_init_module(debugger: lldb.SBDebugger, _internal_dict: dict) -> None:
    """Called automatically when this module is imported via 'command script import'."""
    install(debugger)
    print("[uefi] UEFI debug commands installed.  Try: uefi modules")
