# Copyright (c) Meta Platforms, Inc. and affiliates.
# (C) Copyright IBM Corp. 2026
# SPDX-License-Identifier: LGPL-2.1-or-later

"""
Kmodify
-------

The ``drgn.helpers.experimental.kmodify`` module provides experimental helpers
for modifying the state of the running kernel. This works by loading a
temporary kernel module, so the kernel must support loadable kernel modules
(``CONFIG_MODULES=y``) and allow loading unsigned modules
(``CONFIG_MODULE_SIG_FORCE=n``). It is currently implemented for x86-64 and
ppc64le.

.. warning::
    These helpers are powerful but **extremely** dangerous. Use them with care.
"""

import ctypes
import errno
import operator
import os
import random
import re
import string
import struct
import sys
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Union,
)

if TYPE_CHECKING:
    from _typeshed import SupportsWrite

    if sys.version_info < (3, 11):
        from typing_extensions import assert_never
    else:
        from typing import assert_never  # novermin

from _drgn_util.elf import ET, SHF, SHN, SHT, STB, STT, STV
from _drgn_util.platform import SYS
from drgn import (
    Architecture,
    FaultError,
    IntegerLike,
    Object,
    ObjectAbsentError,
    PlatformFlags,
    PrimitiveType,
    Program,
    ProgramFlags,
    Type,
    TypeKind,
    alignof,
    cast,
    implicit_convert,
    offsetof,
    sizeof,
)
from drgn.helpers.common.prog import takes_program_or_default

__all__ = (
    "call_function",
    "call_functions",
    "pass_pointer",
    "write_memory",
    "write_object",
)


_c = ctypes.CDLL(None, use_errno=True)
_syscall = _c.syscall
_syscall.restype = ctypes.c_long


# os.memfd_create() was added in Python 3.8, and only with glibc >= 2.27
# (manylinux2014 uses glibc 2.17). The syscall was added in Linux 3.17, so fall
# back to using it directly.
if hasattr(os, "memfd_create"):
    _memfd_create = os.memfd_create  # novermin
else:

    def _memfd_create(
        name: str,
        flags: int = 1,  # MFD_CLOEXEC
    ) -> int:
        fd = _syscall(
            ctypes.c_long(SYS["memfd_create"]),
            ctypes.c_char_p(os.fsencode(name)),
            ctypes.c_uint(flags),
        )
        if fd < 0:
            errnum = ctypes.get_errno()
            raise OSError(errnum, os.strerror(errnum))
        return fd


class _ElfSection:
    def __init__(
        self,
        *,
        name: str,
        type: SHT,
        flags: SHF = SHF(0),
        data: bytes,
        addr: int = 0,
        link: int = 0,
        info: int = 0,
        addralign: int = 1,
        entsize: int = 0,
    ) -> None:
        self.name = name
        self.type = type
        self.flags = flags
        self.data = data
        self.addr = addr
        self.link = link
        self.info = info
        self.addralign = addralign
        self.entsize = entsize


class _ElfSymbol(NamedTuple):
    name: str
    value: int
    size: int
    section: Union[str, SHN]
    type: STT
    binding: STB
    visibility: STV = STV.DEFAULT


class _ElfRelocation(NamedTuple):
    offset: int
    type: int
    symbol_name: str
    section_symbol: bool
    addend: int = 0


def _write_elf(
    file: "SupportsWrite[bytes]",
    *,
    machine: int,
    is_little_endian: bool,
    is_64_bit: bool,
    rela: bool,
    sections: Sequence[_ElfSection],
    symbols: Sequence[_ElfSymbol],
    relocations: Mapping[str, Sequence[_ElfRelocation]],
    flags: int = 0,
) -> None:
    endian = "<" if is_little_endian else ">"
    if is_64_bit:
        ehdr_struct = struct.Struct(endian + "16BHHIQQQIHHHHHH")
        shdr_struct = struct.Struct(endian + "IIQQQQIIQQ")
        rela_struct = struct.Struct(endian + "QQq")

        def r_info(sym: int, type: int) -> int:
            return (sym << 32) | type

        sym_struct = struct.Struct(endian + "IBBHQQ")

        def sym_fields(sym: _ElfSymbol) -> Tuple[int, int, int, int, int]:
            return (
                (sym.binding << 4) + (sym.type & 0xF),
                sym.visibility,
                (
                    section_name_to_index[sym.section]
                    if isinstance(sym.section, str)
                    else sym.section
                ),
                sym.value,
                sym.size,
            )

    else:
        ehdr_struct = struct.Struct(endian + "16BHHIIIIIHHHHHH")
        shdr_struct = struct.Struct(endian + "10I")
        rela_struct = struct.Struct(endian + "IIi")

        def r_info(sym: int, type: int) -> int:
            return (sym << 8) | type

        sym_struct = struct.Struct(endian + "IIIBBH")

        def sym_fields(sym: _ElfSymbol) -> Tuple[int, int, int, int, int]:
            return (
                sym.value,
                sym.size,
                (sym.binding << 4) + (sym.type & 0xF),
                sym.visibility,
                (
                    section_name_to_index[sym.section]
                    if isinstance(sym.section, str)
                    else sym.section
                ),
            )

    section_symbols = [
        _ElfSymbol(
            name="",
            value=0,
            size=0,
            type=STT.SECTION,
            binding=STB.LOCAL,
            section=section.name,
        )
        for section in sections
        if section.type == SHT.PROGBITS
    ]
    section_name_to_symbol_index = {
        sym.section: i for i, sym in enumerate(section_symbols, 1)
    }
    symbol_name_to_index = {
        sym.name: i for i, sym in enumerate(symbols, 1 + len(section_symbols))
    }
    section_symbols.extend(symbols)
    symbols = section_symbols
    del section_symbols

    def relocation_symbol_index(reloc: _ElfRelocation) -> int:
        if reloc.section_symbol:
            return section_name_to_symbol_index[reloc.symbol_name]
        else:
            return symbol_name_to_index[reloc.symbol_name]

    if rela:
        reloc_prefix = ".rela"
        reloc_sht = SHT.RELA
        reloc_size = rela_struct.size

        def relocation_data(relocations: Sequence[_ElfRelocation]) -> bytes:
            data = bytearray(len(relocations) * rela_struct.size)
            for i, relocation in enumerate(relocations):
                rela_struct.pack_into(
                    data,
                    i * rela_struct.size,
                    relocation.offset,
                    r_info(
                        relocation_symbol_index(relocation),
                        relocation.type,
                    ),
                    relocation.addend,
                )
            return data

    else:
        raise NotImplementedError("SHT_REL relocations")

    symtab_section_index = 1 + len(sections) + len(relocations)

    sections = list(sections)
    i = 0
    while i < len(sections):
        section = sections[i]
        try:
            section_relocations = relocations[section.name]
        except KeyError:
            i += 1
            continue
        sections.insert(
            i + 1,
            _ElfSection(
                name=reloc_prefix + section.name,
                type=reloc_sht,
                flags=SHF.INFO_LINK,
                data=relocation_data(section_relocations),
                link=symtab_section_index,
                info=i + 1,
                addralign=8 if is_64_bit else 4,
                entsize=reloc_size,
            ),
        )
        i += 2

    section_name_to_index = {section.name: i for i, section in enumerate(sections, 1)}

    if len(sections) < symtab_section_index - 1:
        raise ValueError(
            f"relocations for unknown section {', '.join(relocations.keys() - section_name_to_index)}"
        )

    symtab_data = bytearray((len(symbols) + 1) * sym_struct.size)
    strtab_data = bytearray(1)

    sym_local_end = 1
    for i, sym in enumerate(symbols, 1):
        if sym.name:
            st_name = len(strtab_data)
            strtab_data.extend(sym.name.encode())
            strtab_data.append(0)
        else:
            st_name = 0

        sym_struct.pack_into(
            symtab_data, i * sym_struct.size, st_name, *sym_fields(sym)
        )
        if sym.binding == STB.LOCAL:
            if sym_local_end != i:
                raise ValueError("local symbol after non-local symbol")
            sym_local_end = i + 1

    sections.append(
        _ElfSection(
            name=".symtab",
            type=SHT.SYMTAB,
            data=symtab_data,
            link=len(sections) + 2,
            info=sym_local_end,
            entsize=sym_struct.size,
        )
    )
    sections.append(_ElfSection(name=".strtab", type=SHT.STRTAB, data=strtab_data))

    shstrtab_data = bytearray(1)
    sh_name = []
    for section in sections:
        sh_name.append(len(shstrtab_data))
        shstrtab_data.extend(section.name.encode())
        shstrtab_data.append(0)
    sh_name.append(len(shstrtab_data))
    shstrtab_data.extend(b".shstrtab\0")
    sections.append(_ElfSection(name=".shstrtab", type=SHT.STRTAB, data=shstrtab_data))

    shnum = len(sections) + 1  # + 1 for the SHT_NULL section
    headers_size = ehdr_struct.size + shdr_struct.size * shnum
    file.write(
        ehdr_struct.pack(
            0x7F,  # ELFMAG0
            ord("E"),  # ELFMAG1
            ord("L"),  # ELFMAG2
            ord("F"),  # ELFMAG3
            2 if is_64_bit else 1,  # EI_CLASS = ELFCLASS64 or ELFCLASS32
            1 if is_little_endian else 2,  # EI_DATA = ELFDATA2LSB or ELFDATA2MSB
            1,  # EI_VERSION = EV_CURRENT
            0,  # EI_OSABI = ELFOSABI_NONE
            0,  # EI_ABIVERSION
            0,
            0,
            0,
            0,
            0,
            0,
            0,  # EI_PAD
            ET.REL,  # e_type
            machine,
            1,  # e_version = EV_CURRENT
            0,  # e_entry
            0,  # e_phoff
            ehdr_struct.size,  # e_shoff
            flags,  # e_flags
            ehdr_struct.size,  # e_ehsize
            0,  # e_phentsize
            0,  # e_phnum
            shdr_struct.size,  # e_shentsize
            shnum,  # e_shnum
            shnum - 1,  # e_shstrndx
        )
    )

    # SHT_NULL section.
    file.write(bytes(shdr_struct.size))

    section_data_offset = headers_size
    for i, section in enumerate(sections):
        section_data_offset += -section_data_offset % section.addralign
        file.write(
            shdr_struct.pack(
                sh_name[i],  # sh_name
                section.type,  # sh_type
                section.flags,  # sh_flags
                section.addr,  # sh_addr
                section_data_offset,  # sh_offset
                len(section.data),  # sh_size
                section.link,  # sh_link
                section.info,  # sh_info
                section.addralign,  # sh_addralign
                section.entsize,  # sh_entsize
            )
        )
        section_data_offset += len(section.data)

    section_data_offset = headers_size
    for section in sections:
        padding = -section_data_offset % section.addralign
        if padding:
            file.write(bytes(padding))
        section_data_offset += padding
        file.write(section.data)
        section_data_offset += len(section.data)


# Abstract syntax tree-ish representation of code to inject.
class _Integer:
    def __init__(self, size: int, value: IntegerLike) -> None:
        self.size = size
        self.value = operator.index(value)


class _Symbol(NamedTuple):
    name: str
    offset: int = 0
    section: bool = False


class _Call(NamedTuple):
    func: _Symbol
    args: Sequence[Union[_Integer, _Symbol]]


class _StoreReturnValue(NamedTuple):
    size: int
    dst: _Symbol


class _Return(NamedTuple):
    value: _Integer


class _ReturnIfLastReturnValueNonZero(NamedTuple):
    value: _Integer


class _AtomicSetBit(NamedTuple):
    nr: int
    address: _Integer


class _AtomicClearBit(NamedTuple):
    nr: int
    address: _Integer


_FunctionBodyNode = Union[
    _Call,
    _StoreReturnValue,
    _Return,
    _ReturnIfLastReturnValueNonZero,
    _AtomicSetBit,
    _AtomicClearBit,
]


class _Function(NamedTuple):
    body: Sequence[_FunctionBodyNode]


class _CodeGenResult(NamedTuple):
    code: bytes
    code_relocations: Sequence[_ElfRelocation]
    # Architectures that address their own sections through a Table of Contents
    # (ppc64le) emit a .toc section and its relocations here. Architectures that
    # don't (x86-64) leave these empty.
    toc: bytes = b""
    toc_relocations: Sequence[_ElfRelocation] = ()


class _CodeGen_x86_64:
    _R_X86_64_PC32 = 2
    _R_X86_64_PLT32 = 4
    _R_X86_64_32S = 11

    _rax = 0
    _r11 = 11

    _argument_registers = (
        7,  # rdi
        6,  # rsi,
        2,  # rdx
        1,  # rcx
        8,  # r8
        9,  # r9
    )

    def __init__(self) -> None:
        self.code = bytearray()
        self.relocations: List[_ElfRelocation] = []
        self._epilogue_jumps: List[int] = []

    def enter_frame(self, size: int) -> None:
        if size < 0:
            raise ValueError("invalid stack frame size")

        self.code.extend(
            # endbr64
            # This is only needed if CONFIG_X86_KERNEL_IBT=y, but it's much
            # simpler to do it unconditionally, and it's a no-op if not needed.
            b"\xF3\x0F\x1E\xFA"
            # Set up the frame pointer.
            # push %rbp
            b"\x55"
            # mov %rsp, %rbp
            b"\x48\x89\xE5"
        )

        # The System V ABI requires that rsp % 16 == 0 on function entry. We
        # need to make sure that rsp % 16 == 8 in the function body so that the
        # return address pushed by the call will make rsp % 16 == 0. push %rbp
        # makes rsp % 16 == 8. So, we need to align the requested size up to 16
        # bytes.
        size = (size + 15) & ~15
        if size > 0:
            # sub $size, %rsp
            if size < 128:
                self.code.extend(b"\x48\x83\xEC")
                self.code.append(size)
            else:
                self.code.extend(b"\x48\x81\xEC")
                self.code.extend(size.to_bytes(4, "little", signed=True))

    def leave_frame(self) -> None:
        # Fix up all of the jumps to the epilogue.
        for offset in self._epilogue_jumps:
            self.code[offset - 4 : offset] = (len(self.code) - offset).to_bytes(
                4, "little", signed=True
            )

        self.code.extend(
            # leave
            b"\xC9"
            # ret
            b"\xC3"
        )

    def _mov_imm(self, i: _Integer, reg: int, sign_extend_bits: int = 0) -> None:
        value = i.value & ((1 << max(i.size * 8, sign_extend_bits)) - 1)
        assert value >= 0 and value <= 0xFFFFFFFFFFFFFFFF
        assert reg < 16
        if value <= 0xFFFFFFFF:
            if reg >= 8:
                self.code.append(0x41)  # REX.B
                reg -= 8
            self.code.append(0xB8 + reg)
            self.code.extend(value.to_bytes(4, "little"))
        else:
            rex = 0x48  # REX.W
            if reg >= 8:
                rex |= 1  # REX.B
                reg -= 8
            self.code.append(rex)
            if value >= 0xFFFFFFFF80000000:
                self.code.append(0xC7)
                self.code.append(0xC0 + reg)
                self.code.extend((value & 0xFFFFFFFF).to_bytes(4, "little"))
            else:
                self.code.append(0xB8 + reg)
                self.code.extend(value.to_bytes(8, "little"))

    def _mov_symbol(self, sym: _Symbol, reg: int) -> None:
        rex = 0x48  # REX.W
        if reg >= 8:
            rex |= 1  # REX.B
            reg -= 8
        self.code.append(rex)
        self.code.append(0xC7)
        self.code.append(0xC0 + reg)
        self.relocations.append(
            _ElfRelocation(
                offset=len(self.code),
                type=self._R_X86_64_32S,
                symbol_name=sym.name,
                section_symbol=sym.section,
                addend=sym.offset,
            )
        )
        self.code.extend(bytes(4))

    def _store_rax_on_stack(self, offset: int) -> None:
        # mov %rax, offset(%rsp)
        if offset == 0:
            self.code.extend(b"\x48\x89\x04\x24")
        elif -128 <= offset < 128:
            self.code.extend(b"\x48\x89\x44\x24")
            self.code.append(offset & 0xFF)
        else:
            self.code.extend(b"\x48\x89\x84\x24")
            self.code.extend(offset.to_bytes(4, "little", signed=True))

    def _store_imm_on_stack(self, i: _Integer, offset: int) -> None:
        value = i.value & ((1 << max(i.size * 8, 64)) - 1)
        if (0 <= value <= 0x7FFFFFFF) or (
            0xFFFFFFFF80000000 <= value <= 0xFFFFFFFFFFFFFFFF
        ):
            # mov $value, offset(%rsp)
            if offset == 0:
                self.code.extend(b"\x48\xC7\x04\x24")
            elif -128 <= offset < 128:
                self.code.extend(b"\x48\xC7\x44\x24")
                self.code.append(offset & 0xFF)
            else:
                self.code.extend(b"\x48\xC7\x84\x24")
                self.code.extend(offset.to_bytes(4, "little", signed=True))
            self.code.extend((value & 0xFFFFFFFF).to_bytes(4, "little"))
        else:
            self._mov_imm(i, self._rax, 64)
            self._store_rax_on_stack(offset)

    def _store_symbol_on_stack(self, sym: _Symbol, offset: int) -> None:
        self._mov_symbol(sym, self._rax)
        self._store_rax_on_stack(offset)

    def call(self, func: _Symbol, args: Sequence[Union[_Integer, _Symbol]]) -> None:
        for i, arg in enumerate(args):
            if i < len(self._argument_registers):
                reg = self._argument_registers[i]
                if isinstance(arg, _Integer):
                    # Clang/LLVM as of version 19 relies on <32-bit arguments
                    # being sign-extended to 32 bits despite this not being
                    # guaranteed by the psABI. It's unclear whether this will
                    # be resolved by changing LLVM or the psABI, so work around
                    # it for now. See:
                    # https://groups.google.com/g/x86-64-abi/c/h7FFh30oS3s/m/Gksanh3WAAAJ
                    # https://github.com/llvm/llvm-project/issues/12579
                    # https://gcc.gnu.org/bugzilla/show_bug.cgi?id=46942
                    self._mov_imm(arg, reg, 32)
                else:
                    self._mov_symbol(arg, reg)
            else:
                stack_offset = 8 * (i - len(self._argument_registers))
                if isinstance(arg, _Integer):
                    self._store_imm_on_stack(arg, stack_offset)
                else:
                    self._store_symbol_on_stack(arg, stack_offset)

        # call near
        self.code.append(0xE8)
        self.relocations.append(
            _ElfRelocation(
                offset=len(self.code),
                type=self._R_X86_64_PLT32,
                symbol_name=func.name,
                section_symbol=func.section,
                addend=-4,
            )
        )
        self.code.extend(bytes(4))

    def store_return_value(self, size: int, dst: _Symbol) -> None:
        if size == 1:
            # movb %al, ...
            self.code.extend(b"\x88\x05")
        elif size == 2:
            # movw %ax, ...
            self.code.extend(b"\x66\x89\x05")
        elif size == 4:
            # movl %eax, ...
            self.code.extend(b"\x89\x05")
        elif size == 8:
            # movq %rax, ...
            self.code.extend(b"\x48\x89\x05")
        else:
            raise NotImplementedError("{size}-byte return values not implemented")
        self.relocations.append(
            _ElfRelocation(
                offset=len(self.code),
                type=self._R_X86_64_PC32,
                symbol_name=dst.name,
                section_symbol=dst.section,
                addend=dst.offset - 4,
            )
        )
        # ... 0x0(%rip)
        self.code.extend(bytes(4))

    def return_(self, value: _Integer, last: bool) -> None:
        if value.size > 8:
            raise NotImplementedError(
                "return values larger than 8 bytes not implemented"
            )
        self._mov_imm(value, self._rax)
        # Jump to the function epilogue. If this return is the last operation,
        # we can fall through instead of jumping.
        if not last:
            # jmp
            self.code.extend(b"\xE9\x00\x00\x00\x00")
            # The destination needs to be fixed up later.
            self._epilogue_jumps.append(len(self.code))

    def return_if_last_return_value_nonzero(self, value: _Integer) -> None:
        if value.size > 8:
            raise NotImplementedError(
                "return values larger than 8 bytes not implemented"
            )
        # mov %rax, %rdx
        self.code.extend(b"\x48\x89\xC2")
        self._mov_imm(value, self._rax)
        # Jump to the function epilogue if the last return value was non-zero.
        self.code.extend(
            # test %rdx, %rdx
            b"\x48\x85\xD2"
            # jnz
            b"\x0F\x85\x00\x00\x00\x00"
        )
        # The destination needs to be fixed up later.
        self._epilogue_jumps.append(len(self.code))

    def atomic_set_bit(self, nr: int, address: _Integer) -> None:
        # mov $address, %rax
        self._mov_imm(address, self._rax)
        # lock; orb $(1 << nr), (%rax)
        self.code.extend(b"\xf0\x80\x08")
        self.code.append(1 << nr)

    def atomic_clear_bit(self, nr: int, address: _Integer) -> None:
        # mov $address, %rax
        self._mov_imm(address, self._rax)
        # lock; andb $~(1 << nr), (%rax)
        self.code.extend(b"\xf0\x80\x20")
        self.code.append(0xFF ^ (1 << nr))


class _Arch_X86_64:
    ELF_MACHINE = 62  # EM_X86_64
    RELA = True
    ABSOLUTE_ADDRESS_RELOCATION_TYPE = 1  # R_X86_64_64
    # x86-64 needs no extra ELF flags, sections, or symbols. These are declared
    # so that every _Arch exposes the same interface (see _Arch_PPC64, which
    # overrides them) and callers don't need getattr() with defaults.
    ELF_FLAGS = 0
    MODULE_SECTIONS: Sequence[Callable[[], _ElfSection]] = ()
    MODULE_SYMBOLS: Sequence[_ElfSymbol] = ()

    @staticmethod
    def code_gen(
        func: _Function, symbol_addresses: Optional[Mapping[str, int]] = None
    ) -> _CodeGenResult:
        needed_stack_size = 0
        for node in func.body:
            if not isinstance(node, _Call):
                continue
            stack_size = len(_CodeGen_x86_64._argument_registers) * -8
            for arg in node.args:
                if isinstance(arg, _Integer):
                    if arg.size > 8:
                        raise NotImplementedError(
                            "passing integers larger than 8 bytes not implemented"
                        )
                    stack_size += 8
                elif isinstance(arg, _Symbol):
                    stack_size += 8
                else:
                    assert_never(arg)
            if stack_size > needed_stack_size:
                needed_stack_size = stack_size

        code_gen = _CodeGen_x86_64()

        code_gen.enter_frame(needed_stack_size)

        for i, node in enumerate(func.body):
            if isinstance(node, _Call):
                code_gen.call(node.func, node.args)
            elif isinstance(node, _StoreReturnValue):
                code_gen.store_return_value(node.size, node.dst)
            elif isinstance(node, _Return):
                code_gen.return_(node.value, last=i == len(func.body) - 1)
            elif isinstance(node, _ReturnIfLastReturnValueNonZero):
                code_gen.return_if_last_return_value_nonzero(node.value)
            elif isinstance(node, _AtomicSetBit):
                code_gen.atomic_set_bit(node.nr, node.address)
            elif isinstance(node, _AtomicClearBit):
                code_gen.atomic_clear_bit(node.nr, node.address)
            else:
                assert_never(node)

        code_gen.leave_frame()

        return _CodeGenResult(bytes(code_gen.code), code_gen.relocations)


class _CodeGen_ppc64le:
    # ELFv2, little-endian. Instruction encodings mirror the kernel's PPC_RAW_*
    # macros (arch/powerpc/include/asm/ppc-opcode.h); each 32-bit instruction is
    # emitted as 4 little-endian bytes. The unit tests pin structure and
    # composition; the raw encodings are validated end-to-end by the kmodify
    # integration tests under vmtest on ppc64le.

    _r0 = 0
    _r1 = 1
    _r2 = 2
    _r3 = 3
    _r4 = 4
    _r11 = 11
    _r12 = 12
    _argument_registers = (3, 4, 5, 6, 7, 8, 9, 10)

    _R_PPC64_ADDR64 = 38
    _R_PPC64_REL16_HA = 252
    _R_PPC64_REL16_LO = 250
    _R_PPC64_TOC16_DS = 63

    _B = 0x48000000
    _BCTRL = 0x4E800421
    _BLR = 0x4E800020

    def __init__(self) -> None:
        self.code = bytearray()
        self.relocations: List[_ElfRelocation] = []
        self.toc = bytearray()
        self.toc_relocations: List[_ElfRelocation] = []
        self._epilogue_branches: List[int] = []
        self._frame = 0

    def _emit(self, word: int) -> None:
        self.code.extend((word & 0xFFFFFFFF).to_bytes(4, "little"))

    @staticmethod
    def _rt(x: int) -> int:
        return (x & 0x1F) << 21

    @staticmethod
    def _ra(x: int) -> int:
        return (x & 0x1F) << 16

    @staticmethod
    def _rb(x: int) -> int:
        return (x & 0x1F) << 11

    def _addi(self, d: int, a: int, i: int) -> int:
        return 0x38000000 | self._rt(d) | self._ra(a) | (i & 0xFFFF)

    def _addis(self, d: int, a: int, i: int) -> int:
        return 0x3C000000 | self._rt(d) | self._ra(a) | (i & 0xFFFF)

    def _ori(self, a: int, s: int, i: int) -> int:
        return 0x60000000 | self._rt(s) | self._ra(a) | (i & 0xFFFF)

    def _oris(self, a: int, s: int, i: int) -> int:
        return 0x64000000 | self._rt(s) | self._ra(a) | (i & 0xFFFF)

    def _rldicr32(self, a: int, s: int) -> int:
        # rldicr a, s, 32, 31  (SH=32 -> 0x2, ME=31 -> 0x7c0)
        return 0x78000004 | self._rt(s) | self._ra(a) | 0x2 | 0x7C0

    def _std(self, s: int, a: int, i: int) -> int:
        return 0xF8000000 | self._rt(s) | self._ra(a) | (i & 0xFFFC)

    def _stdu(self, s: int, a: int, i: int) -> int:
        return 0xF8000001 | self._rt(s) | self._ra(a) | (i & 0xFFFC)

    def _ld(self, t: int, a: int, i: int) -> int:
        return 0xE8000000 | self._rt(t) | self._ra(a) | (i & 0xFFFC)

    def _stb(self, s: int, a: int, i: int) -> int:
        return 0x98000000 | self._rt(s) | self._ra(a) | (i & 0xFFFF)

    def _sth(self, s: int, a: int, i: int) -> int:
        return 0xB0000000 | self._rt(s) | self._ra(a) | (i & 0xFFFF)

    def _stw(self, s: int, a: int, i: int) -> int:
        return 0x90000000 | self._rt(s) | self._ra(a) | (i & 0xFFFF)

    def _add(self, t: int, a: int, b: int) -> int:
        return 0x7C000214 | self._rt(t) | self._ra(a) | self._rb(b)

    def _or(self, a: int, s: int, b: int) -> int:
        return 0x7C000378 | self._rt(s) | self._ra(a) | self._rb(b)

    def _andc(self, a: int, s: int, b: int) -> int:
        return 0x7C000078 | self._rt(s) | self._ra(a) | self._rb(b)

    def _ldarx(self, t: int, a: int, b: int) -> int:
        return 0x7C0000A8 | self._rt(t) | self._ra(a) | self._rb(b)

    def _stdcx(self, s: int, a: int, b: int) -> int:
        return 0x7C0001AD | self._rt(s) | self._ra(a) | self._rb(b)

    def _cmpdi(self, a: int, i: int) -> int:
        return 0x2C200000 | self._ra(a) | (i & 0xFFFF)

    def _mflr(self, t: int) -> int:
        return 0x7C0802A6 | self._rt(t)

    def _mtlr(self, t: int) -> int:
        return 0x7C0803A6 | self._rt(t)

    def _mtctr(self, t: int) -> int:
        return 0x7C0903A6 | self._rt(t)

    def _load_imm(self, reg: int, value: int) -> None:
        # Materialize the full 64-bit two's-complement of value (ELFv2 requires
        # the caller to sign-/zero-extend sub-doubleword arguments to the whole
        # register, and the callee reads all 64 bits). Never mask to a smaller
        # width.
        v = value & 0xFFFFFFFFFFFFFFFF
        if -0x8000 <= value < 0x8000:
            self._emit(self._addi(reg, 0, value))  # li (sign-extends)
            return
        if -0x80000000 <= value < 0x80000000:
            self._emit(self._addis(reg, 0, (value >> 16) & 0xFFFF))  # lis
            if value & 0xFFFF:
                self._emit(self._ori(reg, reg, value & 0xFFFF))
            return
        self._emit(self._addis(reg, 0, (v >> 48) & 0xFFFF))  # lis  -> bits 48-63
        if (v >> 32) & 0xFFFF:
            self._emit(self._ori(reg, reg, (v >> 32) & 0xFFFF))  # ori -> bits 32-47
        self._emit(self._rldicr32(reg, reg))  # << 32
        if (v >> 16) & 0xFFFF:
            self._emit(self._oris(reg, reg, (v >> 16) & 0xFFFF))  # oris -> bits 16-31
        if v & 0xFFFF:
            self._emit(self._ori(reg, reg, v & 0xFFFF))  # ori -> bits 0-15

    def enter_frame(self, size: int) -> None:
        if size < 0:
            raise ValueError("invalid stack frame size")
        # 32-byte ELFv2 linkage area plus the parameter save area; 16-aligned.
        self._frame = (max(size, 32) + 15) & ~15
        # Global-entry prologue: set the module TOC (r2) from r12 using REL16
        # relocations against .TOC. (the kernel calls init_module with r12 set
        # to its address). Both the @ha and @l relocations must compute
        # (.TOC. - entry) relative to the same anchor (the addis); since the
        # kernel evaluates each as (sym + addend - location), the addi (4 bytes
        # after the addis) carries an addend of +4 to cancel its location offset.
        entry = len(self.code)
        self.relocations.append(
            _ElfRelocation(
                offset=entry,
                type=self._R_PPC64_REL16_HA,
                symbol_name=".TOC.",
                section_symbol=False,
                addend=0,
            )
        )
        self._emit(self._addis(self._r2, self._r12, 0))
        self.relocations.append(
            _ElfRelocation(
                offset=len(self.code),
                type=self._R_PPC64_REL16_LO,
                symbol_name=".TOC.",
                section_symbol=False,
                addend=len(self.code) - entry,
            )
        )
        self._emit(self._addi(self._r2, self._r2, 0))
        self._emit(self._mflr(self._r0))
        # LR save doubleword lives in the caller's frame (offset 16), written
        # before we allocate our own frame.
        self._emit(self._std(self._r0, self._r1, 16))
        self._emit(self._stdu(self._r1, self._r1, -self._frame))
        # TOC save doubleword lives in our own frame (offset 24), reloaded after
        # each call clobbers r2.
        self._emit(self._std(self._r2, self._r1, 24))

    def _restore_toc(self) -> None:
        self._emit(self._ld(self._r2, self._r1, 24))

    def leave_frame(self) -> None:
        # Fix up the branches to the (now known) epilogue.
        target = len(self.code)
        for offset in self._epilogue_branches:
            word = int.from_bytes(self.code[offset : offset + 4], "little")
            disp = target - offset
            if (word & 0xFC000000) == self._B:  # unconditional b
                # The LI field is signed 26 bits (scaled by 4).
                if not -0x2000000 <= disp < 0x2000000:
                    raise OverflowError(
                        f"branch displacement {disp} out of range for b "
                        "(generated helper is too large)"
                    )
                word = (word & ~0x03FFFFFC) | (disp & 0x03FFFFFC)
            else:  # conditional bc
                # The BD field is signed 14 bits (scaled by 4).
                if not -0x8000 <= disp < 0x8000:
                    raise OverflowError(
                        f"branch displacement {disp} out of range for bc "
                        "(generated helper is too large)"
                    )
                word = (word & ~0xFFFC) | (disp & 0xFFFC)
            self.code[offset : offset + 4] = (word & 0xFFFFFFFF).to_bytes(4, "little")
        self._emit(self._addi(self._r1, self._r1, self._frame))
        self._emit(self._ld(self._r0, self._r1, 16))
        self._emit(self._mtlr(self._r0))
        self._emit(self._BLR)

    def _ensure_data_toc_slot(self) -> int:
        # A single TOC slot holds the .data base, filled by R_PPC64_ADDR64. All
        # .data references reuse it (offsets are added with addi).
        if not self.toc:
            self.toc_relocations.append(
                _ElfRelocation(
                    offset=0,
                    type=self._R_PPC64_ADDR64,
                    symbol_name=".data",
                    section_symbol=True,
                )
            )
            self.toc.extend(b"\0" * 8)
        return 0

    def _load_data_ptr(self, reg: int, offset: int) -> None:
        slot = self._ensure_data_toc_slot()
        self.relocations.append(
            _ElfRelocation(
                offset=len(self.code),
                type=self._R_PPC64_TOC16_DS,
                symbol_name=".toc",
                section_symbol=True,
                addend=slot,
            )
        )
        self._emit(self._ld(reg, self._r2, 0))  # ld reg, .data@toc(r2)
        if offset:
            self._emit(self._addi(reg, reg, offset))

    def _materialize(self, reg: int, arg: Union[_Integer, _Symbol]) -> None:
        if isinstance(arg, _Integer):
            self._load_imm(reg, arg.value)
        else:
            # The only symbols passed as arguments are .data references.
            self._load_data_ptr(reg, arg.offset)

    def call(
        self, target_address: int, args: Sequence[Union[_Integer, _Symbol]]
    ) -> None:
        n_reg = len(self._argument_registers)
        # Stage stack arguments first, using r11 as scratch so we don't clobber
        # the argument registers.
        for i in range(n_reg, len(args)):
            self._materialize(self._r11, args[i])
            self._emit(self._std(self._r11, self._r1, 32 + 8 * i))
        for i in range(min(len(args), n_reg)):
            self._materialize(self._argument_registers[i], args[i])
        # Unlike x86-64, which emits a loader-resolved relocation, ppc64le bakes
        # the target in as an immediate, so it must be a live, stable kallsyms
        # address (kmodify only ever modifies a running kernel). r12 must also
        # hold the callee's global entry point, from which the callee computes
        # its own TOC. Materialize it last so building it can't clobber an
        # argument register.
        self._load_imm(self._r12, target_address)
        self._emit(self._mtctr(self._r12))
        self._emit(self._BCTRL)
        self._restore_toc()

    # bne cr0, ... (BO=4 branch-if-false, BI=2 = CR0[EQ]); offset filled later.
    _BNE_CR0 = 0x40820000

    def store_return_value(self, size: int, dst: _Symbol) -> None:
        self._load_data_ptr(self._r11, dst.offset)
        op = {1: self._stb, 2: self._sth, 4: self._stw, 8: self._std}[size]
        self._emit(op(self._r3, self._r11, 0))

    def return_(self, value: _Integer, last: bool) -> None:
        self._load_imm(self._r3, value.value)
        # Jump to the epilogue, unless this is the last node (fall through).
        if not last:
            self._epilogue_branches.append(len(self.code))
            self._emit(self._B)  # b epilogue (fixed up in leave_frame)

    def return_if_last_return_value_nonzero(self, value: _Integer) -> None:
        # The previous call's result is still in r3; test it before overwriting.
        self._emit(self._cmpdi(self._r3, 0))
        self._load_imm(self._r3, value.value)
        self._epilogue_branches.append(len(self.code))
        self._emit(self._BNE_CR0)  # bne cr0, epilogue (fixed up in leave_frame)

    def _atomic_bit(self, nr: int, address: int, set_bit: bool) -> None:
        aligned = address & ~7
        # Place the bit in the correct little-endian byte lane of the doubleword.
        mask = (1 << nr) << (8 * (address & 7))
        self._load_imm(self._r3, aligned)
        self._load_imm(self._r4, mask)
        start = len(self.code)
        self._emit(self._ldarx(self._r0, 0, self._r3))
        if set_bit:
            self._emit(self._or(self._r0, self._r0, self._r4))
        else:
            self._emit(self._andc(self._r0, self._r0, self._r4))
        self._emit(self._stdcx(self._r0, 0, self._r3))
        disp = start - len(self.code)
        # bne back to ldarx if the reservation was lost (stdcx. cleared CR0[EQ]).
        # The backward displacement is tiny, so it always fits the 14-bit field.
        self._emit(self._BNE_CR0 | (disp & 0xFFFC))

    def atomic_set_bit(self, nr: int, address: _Integer) -> None:
        self._atomic_bit(nr, address.value, True)

    def atomic_clear_bit(self, nr: int, address: _Integer) -> None:
        self._atomic_bit(nr, address.value, False)


def _ppc64_stubs_section() -> _ElfSection:
    # The ppc64 module loader (arch/powerpc/kernel/module_64.c) rejects any
    # module that does not contain a .stubs section. We never emit a
    # stub-needing relocation, so an empty section is enough; the loader sizes
    # it itself.
    return _ElfSection(
        name=".stubs",
        type=SHT.PROGBITS,
        flags=SHF.ALLOC | SHF.EXECINSTR,
        data=b"",
        addralign=8,
    )


class _Arch_PPC64:
    ELF_MACHINE = 21  # EM_PPC64
    RELA = True
    ABSOLUTE_ADDRESS_RELOCATION_TYPE = 38  # R_PPC64_ADDR64
    # The ppc64le loader's module_elf_check_arch() requires the ELFv2 ABI level
    # in e_flags (e_flags & 0x3 == 2); otherwise the module is rejected.
    ELF_FLAGS = 2
    MODULE_SECTIONS = (_ppc64_stubs_section,)
    # The global-entry prologue references the TOC base through the special
    # ".TOC." symbol. The kernel's dedotify() (arch/powerpc/kernel/module_64.c)
    # converts a SHN_UNDEF ".TOC." symbol to SHN_ABS and sets its value to the
    # module's TOC pointer; the symbol must be present for that to happen.
    MODULE_SYMBOLS = (
        _ElfSymbol(
            name=".TOC.",
            value=0,
            size=0,
            type=STT.NOTYPE,
            binding=STB.GLOBAL,
            section=SHN.UNDEF,
        ),
    )

    @staticmethod
    def code_gen(
        func: _Function, symbol_addresses: Optional[Mapping[str, int]] = None
    ) -> _CodeGenResult:
        if symbol_addresses is None:
            raise ValueError("ppc64le code_gen requires symbol_addresses")

        cg = _CodeGen_ppc64le()

        has_call = False
        max_args = 0
        for node in func.body:
            if isinstance(node, _Call):
                has_call = True
                for arg in node.args:
                    if isinstance(arg, _Integer) and arg.size > 8:
                        raise NotImplementedError(
                            "passing integers larger than 8 bytes not implemented"
                        )
                max_args = max(max_args, len(node.args))

        # A variadic callee spills its argument GPRs (r3-r10, eight doublewords)
        # into our parameter save area, so it must hold at least eight
        # doublewords regardless of how many arguments we actually pass;
        # otherwise the spill overruns the frame and corrupts the saved LR.
        cg.enter_frame(32 + 8 * max(max_args, 8) if has_call else 0)

        for i, node in enumerate(func.body):
            if isinstance(node, _Call):
                target_address = symbol_addresses[node.func.name]
                if not target_address:
                    # ppc64le bakes the target into the code as an immediate, so
                    # a zero address (e.g. an unresolved symbol) can't be fixed
                    # up by the loader the way an x86-64 relocation would be.
                    raise ValueError(
                        f"no address for call target {node.func.name!r} "
                        "(unresolved kernel symbol)"
                    )
                cg.call(target_address, node.args)
            elif isinstance(node, _StoreReturnValue):
                cg.store_return_value(node.size, node.dst)
            elif isinstance(node, _Return):
                if node.value.size > 8:
                    raise NotImplementedError(
                        "return values larger than 8 bytes not implemented"
                    )
                cg.return_(node.value, last=i == len(func.body) - 1)
            elif isinstance(node, _ReturnIfLastReturnValueNonZero):
                cg.return_if_last_return_value_nonzero(node.value)
            elif isinstance(node, _AtomicSetBit):
                cg.atomic_set_bit(node.nr, node.address)
            elif isinstance(node, _AtomicClearBit):
                cg.atomic_clear_bit(node.nr, node.address)
            else:
                assert_never(node)

        cg.leave_frame()

        return _CodeGenResult(
            bytes(cg.code), cg.relocations, bytes(cg.toc), cg.toc_relocations
        )


def _find_exported_symbol_in_section(
    prog: Program, name: bytes, start: int, stop: int
) -> int:
    kernel_symbol_type = prog.type("struct kernel_symbol")
    if kernel_symbol_type.has_member("name_offset"):

        def kernel_symbol_name(sym: Object) -> Object:
            return cast("char *", sym.name_offset.address_of_()) + sym.name_offset

    else:

        def kernel_symbol_name(sym: Object) -> Object:
            return sym.name

    syms = Object(prog, prog.pointer_type(kernel_symbol_type), start)
    lo = 0
    hi = (stop - start) // sizeof(kernel_symbol_type)
    while lo < hi:
        mid = (lo + hi) // 2
        sym_name = kernel_symbol_name(syms[mid]).string_()
        if sym_name < name:
            lo = mid + 1
        elif sym_name > name:
            hi = mid
        else:
            return mid
    return -1


# If CONFIG_MODVERSIONS=y, then we need a __versions section containing a CRC
# of each exported symbol that we use. Since we intentionally don't use any
# symbols, we only need it for the special module_layout symbol.
def _get_versions_section(struct_module: Type) -> Optional[_ElfSection]:
    prog = struct_module.prog
    try:
        return prog.cache["kmodify___versions_section"]
    except KeyError:
        pass

    # module_layout is defined if and only if CONFIG_MODVERSIONS=y.
    have_module_layout = False
    try:
        have_module_layout = prog["module_layout"].address_ is not None
    except KeyError:
        pass

    if have_module_layout:
        # We only check the non-GPL-only section because module_layout is
        # non-GPL-only.
        i = _find_exported_symbol_in_section(
            prog,
            b"module_layout",
            prog.symbol("__start___ksymtab").address,
            prog.symbol("__stop___ksymtab").address,
        )
        if i < 0:
            raise LookupError("module_layout not found")

        # Since Linux kernel commit 71810db27c1c ("modversions: treat symbol
        # CRCs as 32 bit quantities") (in v4.10), CRCs are in an array of s32.
        # Before that, they are in an array of unsigned long. Determine the
        # correct type from struct module::crcs.
        module_layout_crc = (
            Object(
                prog,
                struct_module.member("crcs").type,
                prog.symbol("__start___kcrctab").address,
            )[i].value_()
            & 0xFFFFFFFF
        )

        struct_modversion_info = prog.type("struct modversion_info")
        section = _ElfSection(
            name="__versions",
            type=SHT.PROGBITS,
            flags=SHF.ALLOC,
            data=Object(
                prog,
                struct_modversion_info,
                {
                    "crc": module_layout_crc,
                    "name": b"module_layout",
                },
            ).to_bytes_(),
            addralign=alignof(struct_modversion_info),
        )
    else:
        section = None
    prog.cache["kmodify___versions_section"] = section
    return section


class _Kmodify:
    def __init__(self, prog: Program) -> None:
        if prog.flags & (
            ProgramFlags.IS_LINUX_KERNEL | ProgramFlags.IS_LIVE | ProgramFlags.IS_LOCAL
        ) != (
            ProgramFlags.IS_LINUX_KERNEL | ProgramFlags.IS_LIVE | ProgramFlags.IS_LOCAL
        ):
            raise ValueError("kmodify is only available for the running kernel")
        platform = prog.platform
        if platform is None:
            raise ValueError("program platform is not known")
        self.prog = prog
        self.is_little_endian = bool(platform.flags & PlatformFlags.IS_LITTLE_ENDIAN)
        self.is_64_bit = bool(platform.flags & PlatformFlags.IS_64_BIT)

        self.arch: Any
        if platform.arch == Architecture.X86_64:
            self.arch = _Arch_X86_64
        elif platform.arch == Architecture.PPC64:
            if not self.is_little_endian:
                raise NotImplementedError(
                    "kmodify is only implemented for little-endian ppc64"
                )
            self.arch = _Arch_PPC64
        else:
            raise NotImplementedError(
                f"kmodify not implemented for {platform.arch.name} architecture"
            )

    _KMOD_NAME_CHARS = string.digits + string.ascii_letters

    def insert(
        self,
        *,
        name: str,
        code: bytes,
        code_relocations: Sequence[_ElfRelocation],
        data: bytes,
        data_alignment: int,
        symbols: Sequence[_ElfSymbol],
        toc: bytes = b"",
        toc_relocations: Sequence[_ElfRelocation] = (),
    ) -> int:
        struct_module = self.prog.type("struct module")

        module_name = "".join(
            [
                "drgn_kmodify_",
                # Randomize to avoid name collisions.
                *random.choices(self._KMOD_NAME_CHARS, k=12),
                "_",
                name,
            ]
        ).encode("ascii")[: sizeof(struct_module.member("name").type) - 1]

        sections = [
            _ElfSection(
                name=".init.text",
                type=SHT.PROGBITS,
                flags=SHF.ALLOC | SHF.EXECINSTR,
                data=code,
                # This should be good enough for any supported architecture.
                addralign=16,
            ),
            _ElfSection(
                name=".data",
                type=SHT.PROGBITS,
                flags=SHF.WRITE | SHF.ALLOC,
                data=data,
                addralign=data_alignment,
            ),
            _ElfSection(
                name=".gnu.linkonce.this_module",
                type=SHT.PROGBITS,
                flags=SHF.WRITE | SHF.ALLOC,
                data=Object(
                    self.prog, struct_module, {"name": module_name}
                ).to_bytes_(),
                addralign=alignof(struct_module),
            ),
            _ElfSection(
                name=".modinfo",
                type=SHT.PROGBITS,
                flags=SHF.ALLOC,
                data=b"".join(
                    [
                        b"%b=%b\0" % (key, value)
                        for key, value in (
                            (b"license", b"GPL"),
                            (b"depends", b""),
                            # A retpoline kernel complains when loading a
                            # non-retpoline module. We never make indirect
                            # calls, so we can claim to be a retpoline module.
                            # (Note that it's harmless to set this for
                            # non-retpoline kernels.)
                            (b"retpoline", b"Y"),
                            (b"name", module_name),
                            (b"vermagic", self.prog["vermagic"].string_()),
                        )
                    ]
                ),
            ),
            # This section and its associated symbols are required if memory
            # allocation profiling is enabled and is ignored otherwise.
            _ElfSection(
                name=".codetag.alloc_tags",
                type=SHT.PROGBITS,
                flags=SHF.WRITE | SHF.ALLOC,
                data=b"",
            ),
        ]

        # Add the __versions section if needed.
        versions_section = _get_versions_section(struct_module)
        if versions_section is not None:
            sections.append(versions_section)

        # Add any sections the architecture requires unconditionally (e.g. the
        # mandatory empty .stubs section on ppc64).
        for section_factory in self.arch.MODULE_SECTIONS:
            sections.append(section_factory())

        # Add the Table of Contents section if the code generator produced one
        # (ppc64le addresses .data through it).
        if toc:
            sections.append(
                _ElfSection(
                    name=".toc",
                    type=SHT.PROGBITS,
                    flags=SHF.WRITE | SHF.ALLOC,
                    data=toc,
                    addralign=8,
                )
            )

        symbols = [
            *symbols,
            _ElfSymbol(
                name="init_module",
                value=0,
                size=len(code),
                type=STT.FUNC,
                binding=STB.GLOBAL,
                section=".init.text",
            ),
            _ElfSymbol(
                name="__start_alloc_tags",
                value=0,
                size=0,
                type=STT.NOTYPE,
                binding=STB.GLOBAL,
                section=".codetag.alloc_tags",
            ),
            _ElfSymbol(
                name="__stop_alloc_tags",
                value=0,
                size=0,
                type=STT.NOTYPE,
                binding=STB.GLOBAL,
                section=".codetag.alloc_tags",
            ),
            # Symbols the architecture requires (e.g. ppc64's ".TOC."). These are
            # global, so they go after the local symbols above.
            *self.arch.MODULE_SYMBOLS,
        ]

        relocations = {
            ".init.text": code_relocations,
            ".gnu.linkonce.this_module": [
                _ElfRelocation(
                    offset=offsetof(struct_module, "init"),
                    type=self.arch.ABSOLUTE_ADDRESS_RELOCATION_TYPE,
                    symbol_name="init_module",
                    section_symbol=False,
                )
            ],
        }
        if toc_relocations:
            relocations[".toc"] = toc_relocations

        with open(_memfd_create(module_name.decode() + ".ko"), "wb") as f:
            _write_elf(
                f,
                machine=self.arch.ELF_MACHINE,
                is_little_endian=self.is_little_endian,
                is_64_bit=self.is_64_bit,
                rela=self.arch.RELA,
                flags=self.arch.ELF_FLAGS,
                sections=sections,
                symbols=symbols,
                relocations=relocations,
            )
            f.flush()

            if _syscall(
                ctypes.c_long(SYS["finit_module"]),
                ctypes.c_int(f.fileno()),
                ctypes.c_char_p(b""),
                ctypes.c_int(0),
            ):
                return -ctypes.get_errno()
            else:
                return 0


_COPY_TO_FROM_KERNEL_NOFAULT_NAMES = (
    # Names used since Linux kernel commit fe557319aa06 ("maccess: rename
    # probe_kernel_{read,write} to copy_{from,to}_kernel_nofault") (in
    # v5.8-rc2).
    ("copy_to_kernel_nofault", "copy_from_kernel_nofault"),
    # Names used before Linux kernel commit 48c49c0e5f31 ("maccess: remove
    # various unused weak aliases") (in v5.8-rc1).
    ("__probe_kernel_write", "__probe_kernel_read"),
    # Names briefly used between those two commits.
    ("probe_kernel_write", "probe_kernel_read"),
)


def _kernel_function_address(prog: Program, name: str) -> int:
    """
    Return the entry point address of a kernel function by name.

    This uses the symbol table rather than the debug information address
    (``prog[name].address_``). On kernels that split a function into hot and
    cold parts (``-freorder-blocks-and-partition``), the debug information may
    describe the function at a cold fragment's address; calling that fragment
    runs only part of the function. The symbol table always names the real
    entry point.
    """
    return prog.symbol(name).address


@takes_program_or_default
def write_memory(prog: Program, address: IntegerLike, value: bytes) -> None:
    """
    Write a byte string to kernel memory.

    >>> os.uname().sysname
    'Linux'
    >>> write_memory(prog["init_uts_ns"].name.sysname.address_, b"Lol\\0")
    >>> os.uname().sysname
    'Lol'

    .. warning::
        This attempts to detect writes to bad addresses and raise a
        :class:`~drgn.FaultError`, but this is best-effort and may still crash
        the kernel. Writing bad data can of course also cause a crash when the
        data is used. Additionally, this is not atomic, so the data may be
        accessed while it is partially written.

    :param address: Address to write to.
    :param value: Byte string to write.
    :raises FaultError: if the address cannot be written to
    """
    copy_to_kernel_nofault_address = None
    copy_from_kernel_nofault_address = None
    for (
        copy_to_kernel_nofault,
        copy_from_kernel_nofault,
    ) in _COPY_TO_FROM_KERNEL_NOFAULT_NAMES:
        try:
            copy_to_kernel_nofault_address = _kernel_function_address(
                prog, copy_to_kernel_nofault
            )
            copy_from_kernel_nofault_address = _kernel_function_address(
                prog, copy_from_kernel_nofault
            )
            break
        except LookupError:
            pass
    if copy_to_kernel_nofault_address is None:
        raise LookupError("copy_to_kernel_nofault not found")
    if copy_from_kernel_nofault_address is None:
        raise LookupError("copy_from_kernel_nofault not found")

    kmodify = _Kmodify(prog)
    address = operator.index(address)
    sizeof_int = sizeof(prog.type("int"))
    sizeof_void_p = sizeof(prog.type("void *"))
    sizeof_size_t = sizeof(prog.type("size_t"))
    code, code_relocations, toc, toc_relocations = kmodify.arch.code_gen(
        _Function(
            [
                # copy_to_kernel_nofault() can still fault in some cases; see
                # https://lore.kernel.org/all/f0e171cbae576758d9387cee374dd65088e75b07.1725223574.git.osandov@fb.com/
                # copy_from_kernel_nofault() catches some of those cases.
                _Call(
                    _Symbol(copy_from_kernel_nofault),
                    [
                        _Symbol(".data", section=True, offset=len(value)),
                        _Integer(sizeof_void_p, address),
                        _Integer(sizeof_size_t, 1),
                    ],
                ),
                _ReturnIfLastReturnValueNonZero(
                    _Integer(sizeof_int, -errno.EFAULT),
                ),
                _Call(
                    _Symbol(copy_to_kernel_nofault),
                    [
                        _Integer(sizeof_void_p, address),
                        _Symbol(".data", section=True),
                        _Integer(sizeof_size_t, len(value)),
                    ],
                ),
                _ReturnIfLastReturnValueNonZero(
                    _Integer(sizeof_int, -errno.EFAULT),
                ),
                _Return(_Integer(sizeof_int, -errno.EINPROGRESS)),
            ]
        ),
        symbol_addresses={
            copy_from_kernel_nofault: copy_from_kernel_nofault_address,
            copy_to_kernel_nofault: copy_to_kernel_nofault_address,
        },
    )
    ret = kmodify.insert(
        name=f"write_{len(value)}",
        code=code,
        code_relocations=code_relocations,
        toc=toc,
        toc_relocations=toc_relocations,
        data=value + b"\0",
        # Align generously so that the copy can use larger units and small
        # copies can be slightly less racy.
        data_alignment=16,
        symbols=[
            _ElfSymbol(
                name=copy_to_kernel_nofault,
                value=copy_to_kernel_nofault_address,
                size=0,
                type=STT.FUNC,
                binding=STB.LOCAL,
                section=SHN.ABS,
            ),
            _ElfSymbol(
                name=copy_from_kernel_nofault,
                value=copy_from_kernel_nofault_address,
                size=0,
                type=STT.FUNC,
                binding=STB.LOCAL,
                section=SHN.ABS,
            ),
        ],
    )
    if ret != -errno.EINPROGRESS:
        if ret == -errno.EFAULT:
            raise FaultError("could not write to memory", address)
        elif ret:
            raise OSError(-ret, os.strerror(-ret))
        else:
            raise ValueError("module init did not run")


def _modify_bit(prog: Program, nr: int, address: int, value: bool) -> None:
    # This and the codegen representations are all in terms of bytes.
    assert 0 <= nr < 8

    copy_from_kernel_nofault_address = None
    for _, copy_from_kernel_nofault in _COPY_TO_FROM_KERNEL_NOFAULT_NAMES:
        try:
            copy_from_kernel_nofault_address = _kernel_function_address(
                prog, copy_from_kernel_nofault
            )
            break
        except LookupError:
            pass
    if copy_from_kernel_nofault_address is None:
        raise LookupError("copy_from_kernel_nofault not found")
    sizeof_int = sizeof(prog.type("int"))
    sizeof_void_p = sizeof(prog.type("void *"))
    sizeof_size_t = sizeof(prog.type("size_t"))

    kmodify = _Kmodify(prog)
    if not kmodify.is_little_endian:
        # Big-endian needs different calculations for {set,clear}_bit(), and
        # I'm not sure about bit fields. kmodify only supports little-endian
        # architectures at the moment anyways.
        raise NotImplementedError("_modify_bit() is only implemented for little-endian")
    code, code_relocations, toc, toc_relocations = kmodify.arch.code_gen(
        _Function(
            [
                _Call(
                    # Catch invalid addresses instead of crashing. Note that
                    # this won't catch read-only addresses, unfortunately.
                    _Symbol(copy_from_kernel_nofault),
                    [
                        _Symbol(".data", section=True),
                        _Integer(sizeof_void_p, address),
                        _Integer(sizeof_size_t, 1),
                    ],
                ),
                _ReturnIfLastReturnValueNonZero(
                    _Integer(sizeof_int, -errno.EFAULT),
                ),
                (_AtomicSetBit if value else _AtomicClearBit)(
                    nr, _Integer(sizeof_void_p, address)
                ),
                _Return(_Integer(sizeof_int, -errno.EINPROGRESS)),
            ]
        ),
        symbol_addresses={copy_from_kernel_nofault: copy_from_kernel_nofault_address},
    )
    ret = kmodify.insert(
        name="set_bit" if value else "clear_bit",
        code=code,
        code_relocations=code_relocations,
        toc=toc,
        toc_relocations=toc_relocations,
        data=b"\0",
        data_alignment=1,
        symbols=[
            _ElfSymbol(
                name=copy_from_kernel_nofault,
                value=copy_from_kernel_nofault_address,
                size=0,
                type=STT.FUNC,
                binding=STB.LOCAL,
                section=SHN.ABS,
            ),
        ],
    )
    if ret != -errno.EINPROGRESS:
        if ret == -errno.EFAULT:
            raise FaultError("could not write to memory", address)
        elif ret:
            raise OSError(-ret, os.strerror(-ret))
        else:
            raise ValueError("module init did not run")


def _set_or_clear_bit(nr: IntegerLike, bitmap: Object, value: bool) -> None:
    nr = operator.index(nr)
    address = implicit_convert("unsigned long *", bitmap).value_() + (nr // 8)
    nr %= 8
    _modify_bit(bitmap.prog_, nr, address, value)


def set_bit(nr: IntegerLike, bitmap: Object) -> None:
    """
    Atomically set a bit in kernel memory.

    .. warning::
        This attempts to detect bad addresses and raise a
        :class:`~drgn.FaultError`, but this is best-effort and may still crash
        the kernel. In particular, this function will crash the kernel if the
        target address is read-only. Writing an invalid bit can of course also
        cause a crash when the data is used.

    :param nr: Bit number.
    :param bitmap: ``unsigned long *`` or ``unsigned long []``
    """
    _set_or_clear_bit(nr, bitmap, True)


def clear_bit(nr: IntegerLike, bitmap: Object) -> None:
    """
    Atomically clear a bit in kernel memory.

    .. warning::
        The warnings about :func:`set_bit()` also apply to ``clear_bit()``.

    :param nr: Bit number.
    :param bitmap: ``unsigned long *`` or ``unsigned long []``
    """
    _set_or_clear_bit(nr, bitmap, False)


def write_object(
    object: Object, value: Any, *, dereference: Optional[bool] = None
) -> None:
    """
    Write to an object in kernel memory.

    >>> os.system("uptime -p")
    up 12 minutes
    >>> write_object(prog["init_time_ns"].offsets.boottime.tv_sec, 1000000000)
    >>> os.system("uptime -p")
    up 3 decades, 1 year, 37 weeks, 1 hour, 59 minutes

    Bit fields are currently only supported if they are either byte-aligned or
    a single bit. Writes to a bit field are atomic with respect to other bit
    fields.

    .. warning::
        The warnings about :func:`write_memory()` and :func:`set_bit()` also
        apply to ``write_object()``.

    :param object: Object to write to.
    :param value: Value to write. This may be an :class:`~drgn.Object` or a
        Python value. Either way, it will be converted to the type of *object*.
    :param dereference: If *object* is a pointer, whether to dereference it. If
        ``True``, then write to the object pointed to by *object*
        (``*ptr = value``). If ``False``, then write to the pointer itself
        (``ptr = value``). This is a common source of confusion, so it is
        required if *object* is a pointer.
    :raises ValueError: if *object* is not a reference object (i.e., its
        address is not known)
    :raises TypeError: if *object* is a pointer and *dereference* is not given
    :raises TypeError: if *object* is not a pointer and *dereference* is
        ``True``
    :raises NotImplementedError: if *object* is a bit field that is not
        byte-aligned or a single bit
    """
    type = object.type_
    if type.unaliased_kind() == TypeKind.POINTER:
        if dereference is None:
            raise TypeError(
                "to write to pointed-to object (*ptr = value), use dereference=True; "
                "to write to pointer itself (ptr = value), use dereference=False"
            )
        elif dereference:
            object = object[0]
    elif dereference:
        raise TypeError("object is not a pointer")

    address = object.address_
    if address is None:
        raise ValueError("cannot write to value object")

    bit_field_size = object.bit_field_size_
    if isinstance(value, Object):
        value = implicit_convert(type, value, bit_field_size=bit_field_size)
    else:
        value = Object(object.prog_, type, value, bit_field_size=bit_field_size)

    if bit_field_size is None:
        bit_field_size = 0
    bit_offset: int = object.bit_offset_  # type: ignore[assignment]  # address_ is not None, so bit_offset_ is not, either.

    if bit_field_size % 8 == 0 and bit_offset % 8 == 0:
        write_memory(object.prog_, address, value.to_bytes_())
    elif bit_field_size == 1:
        _modify_bit(object.prog_, bit_offset, address, bool(value))
    else:
        raise NotImplementedError("only byte-aligned or 1-bit bit fields are supported")


def _default_argument_promotions(obj: Object) -> Object:
    type = obj.type_.unaliased()
    if type.kind == TypeKind.INT:
        return +obj
    elif type.primitive == PrimitiveType.C_FLOAT:
        return cast("double", obj)
    else:
        return obj


def _resolve_function(prog: Program, func: Union[str, Object]) -> Tuple[Type, Object]:
    if not isinstance(func, Object):
        func = prog.function(func)

    func_type = func.type_.unaliased()
    try:
        if func_type.kind == TypeKind.FUNCTION:
            func_pointer = func.address_of_()
        elif func_type.kind == TypeKind.POINTER:
            func_type = func_type.type.unaliased()
            if func_type.kind != TypeKind.FUNCTION:
                raise TypeError("func must be function or function pointer")
            func_pointer = func.read_()
        else:
            raise TypeError("func must be function or function pointer")
    except ObjectAbsentError:
        raise ObjectAbsentError("function is absent, likely inlined") from None

    return func_type, func_pointer


def _prepare_call_args(
    prog: Program,
    func_type: Type,
    func_pointer: Object,
    args: Sequence[Any],
    data: bytearray,
    data_alignment: int,
    out_pointers: List[Tuple["pass_pointer", int]],
) -> Tuple[List[Union[_Integer, _Symbol]], int]:
    return_type = func_type.type.unaliased()
    if return_type.kind not in {
        TypeKind.VOID,
        TypeKind.INT,
        TypeKind.BOOL,
        TypeKind.ENUM,
        TypeKind.POINTER,
    }:
        raise NotImplementedError(f"{return_type} return values not implemented")

    if len(args) < len(func_type.parameters):
        raise TypeError(f"not enough arguments for {func_pointer}; got {len(args)}")
    if not func_type.is_variadic and len(args) > len(func_type.parameters):
        raise TypeError(f"too many arguments for {func_pointer}; got {len(args)}")

    call_args: List[Union[_Integer, _Symbol]] = []

    def align_data(alignment: int) -> None:
        nonlocal data_alignment
        if alignment > data_alignment:
            data_alignment = alignment
        data.extend(bytes(-len(data) % alignment))

    for i, arg in enumerate(args):
        if i < len(func_type.parameters):
            parameter_type = func_type.parameters[i].type.unaliased()

        if (
            (
                isinstance(arg, (str, bytes, bytearray))
                or (
                    isinstance(arg, pass_pointer)
                    and isinstance(arg.object, (str, bytes, bytearray))
                )
            )
            and i < len(func_type.parameters)
            and parameter_type.kind == TypeKind.POINTER
            and parameter_type.type.unaliased().primitive
            in (
                PrimitiveType.C_CHAR,
                PrimitiveType.C_SIGNED_CHAR,
                PrimitiveType.C_UNSIGNED_CHAR,
            )
        ):
            # Convert strings to null-terminated character arrays.
            if not isinstance(arg, pass_pointer):
                arg = pass_pointer(arg)
            if isinstance(arg.object, str):
                arg.object = arg.object.encode()
            arg.object = Object(
                prog,
                prog.array_type(
                    parameter_type.type,
                    len(arg.object) + 1,
                    language=func_type.language,
                ),
                arg.object,
            )
        elif isinstance(arg, Object) and arg.type_.unaliased_kind() == TypeKind.ARRAY:
            # Convert arrays to pointers.
            if arg.address_ is None:
                arg = pass_pointer(arg)
            else:
                arg = arg + 0

        if isinstance(arg, pass_pointer):
            if not isinstance(arg.object, Object):
                arg.object = Object(prog, value=arg.object)
            type = arg.object.type_
            unaliased_type = type.unaliased()
            if unaliased_type.kind == TypeKind.ARRAY:
                type = unaliased_type.type
            if i < len(func_type.parameters):
                # We don't need the result, just type checking.
                implicit_convert(
                    func_type.parameters[i].type,
                    Object(prog, prog.pointer_type(type), 0),
                )
            value = arg.object.to_bytes_()

            align_data(alignof(arg.object.type_))
            out_pointers.append((arg, len(data)))
            call_args.append(_Symbol(".data", section=True, offset=len(data)))
            data.extend(value)
        else:
            if not isinstance(arg, Object):
                arg = Object(prog, value=arg)
            if i < len(func_type.parameters):
                arg = implicit_convert(func_type.parameters[i].type, arg)
            else:
                arg = _default_argument_promotions(arg)

            type = arg.type_.unaliased()
            if type.kind not in {
                TypeKind.INT,
                TypeKind.BOOL,
                TypeKind.ENUM,
                TypeKind.POINTER,
            }:
                if type.kind in {
                    TypeKind.FLOAT,
                    TypeKind.STRUCT,
                    TypeKind.UNION,
                    TypeKind.CLASS,
                }:
                    raise NotImplementedError(
                        f"passing {type} by value not implemented"
                    )
                else:
                    raise ValueError(f"cannot pass {type} by value")

            call_args.append(_Integer(sizeof(type), arg.value_()))

    return call_args, data_alignment


def _insert_call_function(
    kmodify: _Kmodify,
    *,
    name: str,
    function_body: List[_FunctionBodyNode],
    symbols: List[_ElfSymbol],
    data: bytearray,
    data_alignment: int,
    out_pointers: List[Tuple["pass_pointer", int]],
) -> Any:
    prog = kmodify.prog

    # copy_to_user() is the more obvious choice, but it's an inline function.
    copy_to_user_nofault_address = None
    for copy_to_user_nofault in (
        # Name used since Linux kernel commit c0ee37e85e0e ("maccess: rename
        # probe_user_{read,write} to copy_{from,to}_user_nofault") (in
        # v5.8-rc2).
        "copy_to_user_nofault",
        # Name used before Linux kernel commit 48c49c0e5f31 ("maccess: remove
        # various unused weak aliases") (in v5.8-rc1).
        "__probe_user_write",
        # Name briefly used between those two commits.
        "probe_user_write",
    ):
        try:
            copy_to_user_nofault_address = _kernel_function_address(
                prog, copy_to_user_nofault
            )
            break
        except LookupError:
            continue
    if copy_to_user_nofault_address is None:
        raise LookupError("copy_to_user_nofault not found")

    sizeof_int = sizeof(prog.type("int"))
    out_buf = None
    if data:
        out_buf = ctypes.create_string_buffer(len(data))
        function_body.append(
            _Call(
                _Symbol(copy_to_user_nofault),
                [
                    _Integer(
                        sizeof(prog.type("void *")),
                        ctypes.addressof(out_buf),
                    ),
                    _Symbol(".data", section=True),
                    _Integer(sizeof(prog.type("size_t")), len(data)),
                ],
            )
        )
        function_body.append(
            _ReturnIfLastReturnValueNonZero(_Integer(sizeof_int, -errno.EFAULT))
        )
        symbols.append(
            _ElfSymbol(
                name=copy_to_user_nofault,
                value=copy_to_user_nofault_address,
                size=0,
                type=STT.FUNC,
                binding=STB.LOCAL,
                section=SHN.ABS,
            )
        )

    function_body.append(_Return(_Integer(sizeof_int, -errno.EINPROGRESS)))

    # ppc64le bakes call-target addresses as immediates, so the code generator
    # needs each referenced function's address. The symbols (with their values)
    # are already built above, before this code_gen call.
    symbol_addresses = {symbol.name: symbol.value for symbol in symbols}
    code, code_relocations, toc, toc_relocations = kmodify.arch.code_gen(
        _Function(function_body), symbol_addresses=symbol_addresses
    )

    ret = kmodify.insert(
        name=name,
        code=code,
        code_relocations=code_relocations,
        toc=toc,
        toc_relocations=toc_relocations,
        data=data,
        data_alignment=data_alignment,
        symbols=symbols,
    )
    if ret != -errno.EINPROGRESS:
        if ret:
            raise OSError(-ret, os.strerror(-ret))
        else:
            raise ValueError("module init did not run")

    for out_pointer, offset in out_pointers:
        out_pointer.object = Object.from_bytes_(
            prog,
            out_pointer.object.type_,
            out_buf,  # type: ignore[arg-type]  # out_buf can't be None here.
            bit_offset=offset * 8,
        )

    return out_buf


@takes_program_or_default
def call_function(prog: Program, func: Union[str, Object], *args: Any) -> Object:
    """
    Call a function in the kernel.

    >>> task = find_task(99)
    >>> if task:
    ...     call_function("wake_up_process", task)
    ...
    (int)1

    Arguments can be either :class:`~drgn.Object`\\ s or Python values. The
    function return value is returned as an :class:`~drgn.Object`:

    >>> # GFP_KERNEL isn't in the kernel debug info
    >>> # We have to use this trick to get it.
    >>> for flag in prog["gfpflag_names"]:
    ...     if flag.name.string_() == b"GFP_KERNEL":
    ...             GFP_KERNEL = flag.mask
    ...             break
    ...
    >>> # kmalloc() is actually a macro.
    >>> # We have to call the underlying function.
    >>> p = call_function("__kmalloc_noprof", 13, GFP_KERNEL)
    >>> p
    (void *)0xffff991701ef43c0
    >>> identify_address(p)
    'slab object: kmalloc-16+0x0'
    >>> call_function("kfree", p)
    (void)<absent>
    >>> identify_address(p)
    'free slab object: kmalloc-16+0x0'

    Variadic functions are also supported:

    >>> call_function("_printk", "Hello, world! %d\\n", Object(prog, "int", 1234))
    (int)18
    >>> os.system("dmesg | tail -1")
    [ 1138.223004] Hello, world! 1234

    Constructed values can be passed by pointer using :class:`pass_pointer()`:

    >>> sb = prog["init_fs"].root.mnt.mnt_sb
    >>> sb.s_shrink.scan_objects
    (unsigned long (*)(struct shrinker *, struct shrink_control *))super_cache_scan+0x0 = 0xffffffffbda4c487
    >>> sc = pass_pointer(Object(prog, "struct shrink_control",
    ...                   {"gfp_mask": GFP_KERNEL, "nr_to_scan": 100, "nr_scanned": 100}))
    >>> call_function(sb.s_shrink.scan_objects, sb.s_shrink, sc)
    (unsigned long)31

    If the function modifies the passed value, the :class:`pass_pointer` object
    is updated:

    >>> sc.object
    (struct shrink_control){
            .gfp_mask = (gfp_t)3264,
            .nid = (int)0,
            .nr_to_scan = (unsigned long)1,
            .nr_scanned = (unsigned long)100,
            .memcg = (struct mem_cgroup *)0x0,
    }

    .. note::
        It is not possible to call some functions, including inlined functions
        and function-like macros. If the unavailable function is a wrapper
        around another function, sometimes the wrapped function can be called
        instead.

    .. warning::
        Calling a function incorrectly may cause the kernel to crash or
        misbehave in various ways.

        The function is called from process context. Note that the function may
        have context, locking, or reference counting requirements.

    :param func: Function to call. May be a function name, function object, or
        function pointer object.
    :param args: Function arguments. :class:`int`, :class:`float`, and
        :class:`bool` arguments are converted as "literals" with
        ``Object(prog, value=...)``. :class:`str` and :class:`bytes` arguments
        are converted to ``char`` array objects. :class:`pass_pointer`
        arguments are copied to the kernel, passed by pointer, and copied back.
    :return: Function return value.
    :raises TypeError: if the passed arguments have incorrect types for the
        function
    :raises ObjectAbsentError: if the function cannot be called because it is
        inlined
    :raises LookupError: if a function with the given name is not found
        (possibly because it is actually a function-like macro)
    """
    kmodify = _Kmodify(prog)
    func_type, func_pointer = _resolve_function(prog, func)

    out_pointers: List[Tuple[pass_pointer, int]] = []
    data = bytearray()
    call_args, data_alignment = _prepare_call_args(
        prog, func_type, func_pointer, args, data, 1, out_pointers
    )

    function_body: List[_FunctionBodyNode] = [_Call(_Symbol("func"), call_args)]
    symbols = [
        _ElfSymbol(
            name="func",
            value=func_pointer.value_(),
            size=0,
            type=STT.FUNC,
            binding=STB.LOCAL,
            section=SHN.ABS,
        )
    ]

    return_type = func_type.type.unaliased()
    if return_type.kind != TypeKind.VOID:
        alignment = alignof(return_type)
        if alignment > data_alignment:
            data_alignment = alignment
        data.extend(bytes(-len(data) % alignment))
        return_offset = len(data)
        return_size = sizeof(return_type)
        data.extend(bytes(return_size))
        function_body.append(
            _StoreReturnValue(
                return_size,
                _Symbol(".data", section=True, offset=return_offset),
            )
        )

    kmod_name = "call"
    try:
        symbol_name_match = re.match(r"[0-9a-zA-Z_]+", prog.symbol(func_pointer).name)
        if symbol_name_match:
            kmod_name = "call_" + symbol_name_match.group()
    except LookupError:
        pass

    out_buf = _insert_call_function(
        kmodify,
        name=kmod_name,
        function_body=function_body,
        symbols=symbols,
        data=data,
        data_alignment=data_alignment,
        out_pointers=out_pointers,
    )

    if return_type.kind == TypeKind.VOID:
        return Object(prog, func_type.type)
    else:
        return Object.from_bytes_(
            prog, func_type.type, out_buf, bit_offset=return_offset * 8
        )


@takes_program_or_default
def call_functions(prog: Program, calls: Sequence[Sequence[Any]]) -> None:
    """
    Call multiple functions in the kernel.

    This is more efficient than calling :func:`call_function()` multiple times
    because it only inserts one kernel module.

    >>> leaked_namespaces
    [Object(prog, 'struct net *', value=0xffff8f568869af80), ...]
    >>> call_functions([("netns_put", ns) for ns in leaked_namespaces])

    Function return values are ignored. Use :func:`call_function()` if you need
    the return value.

    .. warning::
        See :func:`call_function()` for warnings about calling kernel
        functions.

    :param calls: List of calls, where each call is a tuple of
        ``(func, *args)``. See :func:`call_function()` for details on *func*
        and *args*.
    """
    kmodify = _Kmodify(prog)

    function_body: List[_FunctionBodyNode] = []
    symbols: List[_ElfSymbol] = []
    out_pointers: List[Tuple[pass_pointer, int]] = []
    data = bytearray()
    data_alignment = 1

    first_func_value = None
    multiple_func_values = False
    for call_i, call in enumerate(calls):
        func_type, func_pointer = _resolve_function(prog, call[0])

        call_args, data_alignment = _prepare_call_args(
            prog, func_type, func_pointer, call[1:], data, data_alignment, out_pointers
        )

        symbol_name = f"func{call_i}"
        function_body.append(_Call(_Symbol(symbol_name), call_args))
        func_value = func_pointer.value_()
        symbols.append(
            _ElfSymbol(
                name=symbol_name,
                value=func_value,
                size=0,
                type=STT.FUNC,
                binding=STB.LOCAL,
                section=SHN.ABS,
            )
        )

        if first_func_value is None:
            first_func_value = func_value
        elif func_value != first_func_value:
            multiple_func_values = True

    kmod_name = "call"
    if first_func_value is not None:
        try:
            symbol_name_match = re.match(
                r"[0-9a-zA-Z_]+", prog.symbol(first_func_value).name
            )
            if symbol_name_match:
                kmod_name = "call_" + symbol_name_match.group()
        except LookupError:
            pass

        if multiple_func_values:
            if kmod_name == "call":
                kmod_name = "call_multiple"
            else:
                kmod_name += "_and_more"
        elif len(calls) > 1:
            kmod_name += f"_{len(calls)}x"

    _insert_call_function(
        kmodify,
        name=kmod_name,
        function_body=function_body,
        symbols=symbols,
        data=data,
        data_alignment=data_alignment,
        out_pointers=out_pointers,
    )


class pass_pointer:
    object: Any
    """
    Wrapped object. Updated to an :class:`~drgn.Object` containing the final
    value after the function call.
    """

    def __init__(self, object: Any) -> None:
        """
        Wrapper used to pass values to :func:`call_function()` or
        :func:`call_functions()` by pointer.

        :param object: :class:`~drgn.Object` or Python value to wrap.
        """
        self.object = object

    def __repr__(self) -> str:
        return f"pass_pointer({self.object!r})"
