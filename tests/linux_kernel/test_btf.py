# Copyright (c) 2026 Oracle and/or its affiliates
# SPDX-License-Identifier: LGPL-2.1-or-later

import os
import unittest

from drgn import Object, ObjectNotFoundError, Program, Type, TypeKind
from tests import skip_unless_have_libbpf
from tests.linux_kernel import LinuxKernelTestCase, skip_unless_have_test_kmod

VMLINUX_BTF_PATH = "/sys/kernel/btf/vmlinux"
DRGN_TEST_BTF_PATH = "/sys/kernel/btf/drgn_test"


def compare_types(btf: Type, dwarf: Type, missing_float: bool) -> bool:
    """
    Compare C types from BTF and DWARF without following pointers.

    Similar to tests.identical(), but:
    - Do not compare prog, as types may come from different programs.
    - Only support Types.
    - Do not follow pointers. This avoids accidentally bringing in the
      entire kernel type graph, and also avoids the need to handle cycles.
    - We do still verify that pointer targets are the same kind and, if
      structures, that they have the same tag name.
    """
    # Prior to Linux 5.13, commit db16c1fe92d7b ("bpf: Generate BTF_KIND_FLOAT
    # when linking vmlinux"), floats were generated as BTF_KIND_INT. The
    # motivation for this commit was s390x's arch-specific headers, which
    # include float types. We hit this issue with s390x prior to 5.13, though
    # the patch was backported to stable kernel 5.10. Allow BTF ints to match
    # floats for those kernels.
    if missing_float and btf.kind == TypeKind.INT and dwarf.kind == TypeKind.FLOAT:
        return all(
            getattr(btf, attr, None) == getattr(dwarf, attr, None)
            for attr in ("qualifiers", "language", "name", "size")
        )
    if any(
        getattr(btf, attr, None) != getattr(dwarf, attr, None)
        for attr in (
            "kind",
            "qualifiers",
            "language",
            "primitive",
            "name",
            "tag",
            "size",
            "is_signed",
            "byteorder",
        )
    ):
        return False

    if btf.kind in (TypeKind.STRUCT, TypeKind.UNION):
        if btf.members is None or dwarf.members is None:
            return btf.members is dwarf.members
        return len(btf.members) == len(dwarf.members) and all(
            a.name == b.name
            and a.bit_offset == b.bit_offset
            and a.bit_field_size == b.bit_field_size
            and compare_types(a.type, b.type, missing_float)
            for a, b in zip(btf.members, dwarf.members)
        )
    if btf.kind == TypeKind.ARRAY:
        btf_element = btf.type
        dwarf_element = dwarf.type
        # BTF encodes both flexible and zero-length arrays with length 0.
        dwarf_length = dwarf.length or 0
        # Some BTF producers flatten multidimensional arrays. Preserve the
        # dimensions in the comparison when BTF provides them.
        if btf_element.kind != TypeKind.ARRAY:
            while dwarf_element.kind == TypeKind.ARRAY:
                dwarf_length *= dwarf_element.length or 0
                dwarf_element = dwarf_element.type
        return btf.length == dwarf_length and compare_types(
            btf_element, dwarf_element, missing_float
        )
    if btf.kind == TypeKind.TYPEDEF:
        return compare_types(btf.type, dwarf.type, missing_float)
    if btf.kind == TypeKind.ENUM:
        if btf.enumerators != dwarf.enumerators:
            return False
        if btf.type is None or dwarf.type is None:
            return btf.type is dwarf.type
        # BTF doesn't encode the name of the compatible integer type.
        return (
            btf.type.size == dwarf.type.size
            and btf.type.is_signed == dwarf.type.is_signed
            and btf.type.byteorder == dwarf.type.byteorder
        )
    if btf.kind == TypeKind.FUNCTION:
        return (
            btf.is_variadic == dwarf.is_variadic
            and compare_types(btf.type, dwarf.type, missing_float)
            and len(btf.parameters) == len(dwarf.parameters)
            and all(
                a.name == b.name and compare_types(a.type, b.type, missing_float)
                for a, b in zip(btf.parameters, dwarf.parameters)
            )
        )
    if btf.kind == TypeKind.POINTER:
        if btf.type.kind != dwarf.type.kind:
            return False
        if btf.type.kind in (TypeKind.STRUCT, TypeKind.UNION):
            return btf.type.tag == dwarf.type.tag
    return True


@skip_unless_have_libbpf
class TestLinuxKernelBtf(LinuxKernelTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not os.path.exists(VMLINUX_BTF_PATH):
            raise unittest.SkipTest("BTF is not available")
        try:
            cls.prog.variable("float_ops")
        except ObjectNotFoundError:
            cls.missing_float = True
        else:
            cls.missing_float = False

        cls.btf_prog = Program()
        cls.btf_prog.set_kernel()
        main = cls.btf_prog.main_module("kernel", create=True)
        with open(VMLINUX_BTF_PATH, "rb") as f:
            main.add_btf("main", f.read())

    def compare_types(self, name: str) -> None:
        btf_type = self.btf_prog.type(name)
        dwarf_type = self.prog.type(name)
        self.assertTrue(compare_types(btf_type, dwarf_type, self.missing_float))

    def test_list_head(self):
        self.compare_types("struct list_head")

    def test_task_struct(self):
        self.compare_types("struct task_struct")


@skip_unless_have_test_kmod
@skip_unless_have_libbpf
class TestLinuxKernelModuleBtf(LinuxKernelTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not os.path.exists(DRGN_TEST_BTF_PATH):
            raise unittest.SkipTest("Module BTF is not available")
        try:
            cls.prog.variable("float_ops")
        except ObjectNotFoundError:
            cls.missing_float = True
        else:
            cls.missing_float = False

        cls.btf_prog = Program()
        cls.btf_prog.set_kernel()
        main = cls.btf_prog.main_module("kernel", create=True)
        with open(VMLINUX_BTF_PATH, "rb") as f:
            main.add_btf("main", f.read())
        drgn_test_mod_obj = Object(
            cls.btf_prog,
            "struct module *",
            value=cls.prog.module("drgn_test").object.value_(),
        )
        drgn_test_mod = cls.btf_prog.linux_kernel_loadable_module(
            drgn_test_mod_obj, create=True
        )
        with open(DRGN_TEST_BTF_PATH, "rb") as f:
            drgn_test_mod.add_btf("main", f.read())

    def compare_types(self, name: str) -> None:
        btf_type = self.btf_prog.type(name)
        dwarf_type = self.prog.type(name)
        self.assertTrue(compare_types(btf_type, dwarf_type, self.missing_float))

    def test_drgn_test_blkdev(self):
        self.compare_types("struct drgn_test_blkdev")
