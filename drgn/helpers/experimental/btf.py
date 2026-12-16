# Copyright (c) 2026 Oracle and/or its affiliates
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
BTF
---

This module contains Python helpers to simplify loading BTF debuginfo and
associated kallsyms symbol info.
"""
import os

from drgn import (
    MissingDebugInfoError,
    ModuleFileStatus,
    ObjectNotFoundError,
    Program,
    ProgramFlags,
)
from drgn.helpers.linux.kallsyms import load_module_kallsyms, load_vmlinux_kallsyms
from drgn.helpers.linux.list import list_for_each_entry

__all__ = "load_builtin_btf"


def load_builtin_btf(prog: Program) -> None:
    """
    Use built-in BPF Type Format (BTF) data for debugging the kernel

    This loads the built-in BTF data for the kernel and uses it for type
    finding, as well as limited object finding. This function requires that
    global variable BTF information is present in the debugged kernel. This is
    an unmerged extension to Linux BTF.
    """
    # First, we need the built-in kallsyms
    finder = load_vmlinux_kallsyms(prog)
    prog.register_symbol_finder("vmlinux_kallsyms", finder, enable_index=0)

    # Create the main module if not already existing
    kernel = prog.main_module("kernel", create=True)
    if not kernel.address_ranges:
        kernel.address_ranges = (
            (prog.symbol("_stext").address, prog.symbol("_etext").address),
        )

    use_kernfs = (
        prog.flags & (ProgramFlags.IS_LIVE | ProgramFlags.IS_LOCAL)
        == (ProgramFlags.IS_LIVE | ProgramFlags.IS_LOCAL)
    ) and os.path.isdir("/sys/kernel/btf")

    # Load vmlinux base BTF first.
    if use_kernfs:
        btf = open("/sys/kernel/btf/vmlinux", "rb").read()
    else:
        btf = prog.read(
            prog.symbol("__start_BTF").address,
            prog.symbol("__stop_BTF").address - prog.symbol("__start_BTF").address,
        )
    kernel.add_btf("main", btf)
    kernel.loaded_file_status = ModuleFileStatus.DONT_NEED
    kernel.debug_file_status = ModuleFileStatus.DONT_NEED

    try:
        prog.variable("btf_modules")
    except ObjectNotFoundError as e:
        raise MissingDebugInfoError("Missing global_var data from BTF") from e

    # Load module BTF
    mod_to_btf = {}
    if use_kernfs:
        for name in os.listdir("/sys/kernel/btf"):
            if name in ("vmlinux", "btf_vmlinux_extra"):
                continue
            if name.endswith(".extra"):
                continue
            with open(f"/sys/kernel/btf/{name}", "rb") as f:
                mod_to_btf[name] = f.read()
    else:
        btf_module_tp = prog.type("struct btf_module")
        for btf_mod in list_for_each_entry(
            btf_module_tp, prog["btf_modules"].address_of_(), "list"
        ):
            name = btf_mod.module.name.string_().decode()
            mod_to_btf[name] = prog.read(
                btf_mod.btf,
                btf_mod.btf_data_size.value_(),
            )

    prog.create_loaded_modules()
    for name, data in mod_to_btf.items():
        module = prog.module(name)
        module.add_btf("main", data)
        module.loaded_file_status = ModuleFileStatus.DONT_NEED
        module.debug_file_status = ModuleFileStatus.DONT_NEED

    # Finally, load module_kallsyms
    module_finder = load_module_kallsyms(prog)
    prog.register_symbol_finder("module_kallsyms", module_finder, enable_index=1)
