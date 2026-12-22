# Copyright (c) Meta Platforms, Inc. and affiliates.
# SPDX-License-Identifier: LGPL-2.1-or-later

import struct
import tempfile

from _drgn_util.elf import SHF, SHT
from drgn import Architecture, Object, Platform, PlatformFlags, Program, TypeMember
from tests import TestCase
from tests.dwarf import DW_CFA, DW_TAG, DW_UT
from tests.dwarfwriter import DwarfDie, DwarfUnit, create_dwarf_file
from tests.elfwriter import ElfSection
from tests.resources import get_resource


class TestLinuxUserspaceCoreDump(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prog = Program()
        cls.prog.set_enabled_debug_info_finders([])
        cls.prog.set_core_dump(get_resource("crashme.core"))
        cls.prog.load_debug_info([get_resource("crashme"), get_resource("crashme.so")])
        cls.trace = cls.prog.crashed_thread().stack_trace()

    @classmethod
    def tearDownClass(cls):
        del cls.trace
        del cls.prog

    def test_stack_frame_name(self):
        self.assertEqual(self.trace[0].name, "c")
        self.assertEqual(self.trace[5].name, "0x7f6112ad8088")
        self.assertEqual(self.trace[7].name, "_start")
        self.assertEqual(self.trace[8].name, "???")

    def test_stack_frame_function_name(self):
        self.assertEqual(self.trace[0].function_name, "c")
        self.assertIsNone(self.trace[5].function_name)
        self.assertIsNone(self.trace[7].function_name)
        self.assertIsNone(self.trace[8].function_name)

    def test_stack_frame_contains(self):
        self.assertIn("cm", self.trace[0])
        self.assertNotIn("foo", self.trace[0])
        self.assertNotIn(1, self.trace[0])
        # Make sure that calling the method directly also works.
        self.assertIs(self.trace[0].__contains__("cm"), True)
        self.assertIs(self.trace[0].__contains__("foo"), False)
        self.assertIs(self.trace[0].__contains__(1), False)

    def test_stack_trace_type_error(self):
        self.assertRaises(
            TypeError,
            self.prog.stack_trace,
            Object(self.prog, self.prog.void_type(), address=0),
        )
        self.assertRaises(
            TypeError,
            self.prog.stack_trace,
            Object(self.prog, self.prog.pointer_type(self.prog.void_type()), 0),
        )
        self.assertRaises(
            TypeError,
            self.prog.stack_trace,
            Object(self.prog, self.prog.struct_type(None), address=0),
        )
        self.assertRaises(
            TypeError,
            self.prog.stack_trace,
            Object(self.prog, self.prog.pointer_type(self.prog.struct_type(None)), 0),
        )


class TestAarch64CfiFallback(TestCase):
    def stack_trace(self, cfi, *, pc=0x1000, fp=0x8000):
        prog = Program(Platform(Architecture.AARCH64))
        prog.set_enabled_debug_info_finders([])

        # Version 1 .debug_frame CIE: code alignment 1, data alignment -8,
        # return address in x30. The FDE covers only the middle frame.
        cie = struct.pack("<I", 0xFFFFFFFF) + b"\x01\x00\x01\x78\x1e" + cfi
        cie += bytes(-len(cie) % 4)
        fde = struct.pack("<IQQ", 0, 0x2000, 0x100)
        debug_frame = (
            struct.pack("<I", len(cie)) + cie + struct.pack("<I", len(fde)) + fde
        )
        elf = create_dwarf_file(
            DwarfUnit(DW_UT.compile, DwarfDie(DW_TAG.compile_unit)),
            sections=(
                ElfSection(
                    name=".text",
                    sh_type=SHT.PROGBITS,
                    sh_flags=SHF.ALLOC | SHF.EXECINSTR,
                    vaddr=0x2000,
                    data=bytes(0x100),
                ),
                ElfSection(name=".debug_frame", sh_type=SHT.PROGBITS, data=debug_frame),
            ),
            e_machine=183,  # EM_AARCH64
        )

        # Frame records for a frame without CFI, a frame with CFI, and
        # the outermost frame. All addresses and register values are synthetic.
        stack = struct.pack("<6Q", 0x8010, 0x2008, 0x8020, 0x3008, 0, 0)
        prog.add_memory_segment(
            0x8000,
            len(stack),
            lambda address, count, offset, physical: stack[offset : offset + count],
        )
        word = prog.int_type("unsigned long", 8, False)
        pt_regs = prog.struct_type(
            "pt_regs", 272, (TypeMember(prog.array_type(word, 34), "regs", 0),)
        )
        registers = [0] * 34
        registers[29:33] = [fp, 0x3008, 0x9000, pc]
        regs = Object(prog, pt_regs, {"regs": registers})
        with tempfile.NamedTemporaryFile() as f:
            f.write(elf)
            f.flush()
            module = prog.extra_module("cfi", create=True)
            module.address_range = (0x2000, 0x2100)
            module.try_file(f.name, force=True)
            return prog.stack_trace(regs)

    def test_missing_cfa_after_fallback(self):
        # The first frame has no CFI. Frame-pointer unwinding recovers x29
        # and x30, but not sp. The next frame's CFA depends on sp, while
        # x29/x30 default to same_value. Reusing these registers would repeat
        # PC=0x2008 until the unwinder's iteration limit.
        trace = self.stack_trace(bytes((DW_CFA.def_cfa, 31, 0)))
        self.assertEqual([frame.pc for frame in trace], [0x1000, 0x2008, 0x3008])

    def test_cfa_from_frame_pointer_after_fallback(self):
        trace = self.stack_trace(
            bytes(
                (
                    DW_CFA.def_cfa,
                    29,
                    16,
                    DW_CFA.offset_extended,
                    29,
                    2,
                    DW_CFA.offset_extended,
                    30,
                    1,
                )
            )
        )
        self.assertEqual([frame.pc for frame in trace], [0x1000, 0x2008, 0x3008])
        # CFI can recover sp here, so it should take precedence over fallback.
        self.assertEqual(trace[2].register("sp"), 0x8020)

    def test_cfi_without_cfa_changes_return_address(self):
        # CFI can still recover a different return address without the CFA.
        # Do not discard it merely because sp is unknown.
        trace = self.stack_trace(
            bytes((DW_CFA.def_cfa, 31, 0, DW_CFA.register, 30, 29))
        )
        self.assertEqual(
            [frame.pc for frame in trace], [0x1000, 0x2008, 0x8010, 0x3008]
        )

    def test_cfi_without_cfa_changes_frame_pointer(self):
        # A repeated PC alone is not enough to discard CFI: it may recover
        # a different frame pointer before a later unwind stops.
        trace = self.stack_trace(
            bytes((DW_CFA.def_cfa, 31, 0, DW_CFA.register, 29, 30))
        )
        self.assertEqual([frame.pc for frame in trace], [0x1000, 0x2008, 0x2008])
        self.assertEqual(trace[2].register("x29"), 0x2008)

    def test_cfa_from_known_stack_pointer(self):
        trace = self.stack_trace(bytes((DW_CFA.def_cfa, 31, 16)), pc=0x2008, fp=0x8020)
        self.assertEqual([frame.pc for frame in trace], [0x2008, 0x3008])
        self.assertEqual(trace[1].register("sp"), 0x9010)


class TestStackTraceFromPcs(TestCase):
    def test_no_platform(self):
        self.assertRaises(ValueError, Program().stack_trace_from_pcs, [0xDEADBEEF])

    def test_unknown_platform(self):
        self.assertRaises(
            NotImplementedError,
            Program(
                Platform(
                    Architecture.UNKNOWN,
                    PlatformFlags.IS_64_BIT | PlatformFlags.IS_LITTLE_ENDIAN,
                )
            ).stack_trace_from_pcs,
            [0xDEADBEEF],
        )
