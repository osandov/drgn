#!/usr/bin/env drgn
# Copyright (c) 2026, Aveline Noir
# SPDX-License-Identifier: LGPL-2.1-or-later

# drgn -k contrib/show_hugetlb_resv.py
# drgn -c vmcore -s vmlinux contrib/show_hugetlb_resv.py --json

"""Show where HugeTLB reservations are held, per huge page size.

For each huge page size, compares resv_huge_pages against hugetlbfs
inodes, private owner VMAs and unused subpool reserves. Per-mount
shortfall checks require both size and min_size. TGID and comm come
from one task using the private mapping's mm.

Live scans are not atomic. Counter rechecks can miss an in-progress
truncate or changes that cancel each other out.

Exit status: 0 ok, 1 mismatch, 2 incomplete scan.
"""

import argparse
from collections import defaultdict
from contextlib import contextmanager
import json
import stat
import sys

from drgn import Object, ObjectNotFoundError, ProgramFlags, cast, container_of
from drgn.helpers.linux.fs import mount_dst, super_block_for_each_mount
from drgn.helpers.linux.hugetlb import for_each_hstate, huge_page_size
from drgn.helpers.linux.list import (
    hlist_for_each_entry,
    validate_list_for_each_entry,
)
from drgn.helpers.linux.pid import for_each_task
from drgn.helpers.linux.rbtree import rbtree_preorder_for_each_entry

# Preprocessor macros in mm/hugetlb.c.
HPAGE_RESV_OWNER = 1
HPAGE_RESV_MASK = 3


def error_text(err):
    return f"{type(err).__name__}: {err}"


@contextmanager
def record_errors(issues, what):
    try:
        yield
    except Exception as err:
        issues.append(f"{what}: {error_text(err)}")


def file_regions(resv_map):
    if not resv_map:
        raise ValueError("missing resv_map")
    if resv_map.adds_in_progress:
        raise ValueError("resv_map update in progress")
    head = resv_map.regions.address_of_()
    previous_end = 0
    for entry in validate_list_for_each_entry("struct file_region", head,
                                              "link"):
        rg = entry[0].read_()
        start, end = int(rg.member_("from")), int(rg.to)
        if start < 0 or end < start:
            raise ValueError(f"invalid file region [{start}, {end})")
        if start == end:  # Placeholder.
            continue
        if start < previous_end:
            raise ValueError("overlapping or unordered file regions")
        previous_end = end
        yield start, end


def read_inode(inode, hpage_size, legacy_map_member, alias_member):
    if legacy_map_member is None:
        info = container_of(inode, "struct hugetlbfs_inode_info", "vfs_inode")
        resv_map = info.resv_map.read_()
    else:
        slot = inode.i_data.member_(legacy_map_member)
        resv_map = cast("struct resv_map *", slot).read_()
    resv_map_pages = sum(
        to_idx - from_idx
        for from_idx, to_idx in file_regions(resv_map)
    )
    instantiated = int(inode.i_blocks) * 512 // hpage_size
    # Internal SysV shm and memfd inodes still carry a dentry name here.
    name = None
    try:
        alias = inode.i_dentry.first.read_()
        if alias:
            dentry = container_of(alias, "struct dentry", alias_member)
            raw = dentry.d_name.name.string_()
            name = raw.decode("utf-8", "backslashreplace")
    except Exception:
        pass
    res = {
        "inode": int(inode),
        "ino": int(inode.i_ino),
        "name": name,
        "resv_map_pages": resv_map_pages,
        "instantiated": instantiated,
        "outstanding": resv_map_pages - instantiated,
    }
    if instantiated > resv_map_pages:
        res["outstanding"] = None
        res["excess"] = instantiated - resv_map_pages
    return res


def subpool_limits(spool):
    min_hpages = rsv_hpages = 0
    max_hpages = used_hpages = min_shortfall = None
    if spool is not None:
        if spool.max_hpages != -1:
            max_hpages = int(spool.max_hpages)
            used_hpages = int(spool.used_hpages)
        if spool.min_hpages != -1:
            min_hpages = int(spool.min_hpages)
            rsv_hpages = int(spool.rsv_hpages)
            if used_hpages is not None:
                min_shortfall = max(0, min_hpages - used_hpages - rsv_hpages)
    return {
        "min_hpages": min_hpages,
        "rsv_hpages": rsv_hpages,
        "max_hpages": max_hpages,
        "used_hpages": used_hpages,
        "min_shortfall": min_shortfall,
    }


def init_ns_mount_path(sb):
    try:
        init_ns = sb.prog_["init_task"].nsproxy.mnt_ns.read_()
        seen = set()
        for mnt in super_block_for_each_mount(sb):
            addr = int(mnt)
            if addr in seen:
                raise ValueError(f"duplicate mount {addr:#x} in s_mounts")
            seen.add(addr)
            if mnt.mnt_ns == init_ns:
                return mount_dst(mnt).decode("utf-8", "backslashreplace")
    except Exception as err:
        print(f"warning: mount path for sb {int(sb):#x}: {error_text(err)}",
              file=sys.stderr)
    return None


def collect_superblock(sb, sbi, legacy_map_member, alias_member,
                       mounted_spools, mapped_inodes, issues):
    spool_ptr = sbi.spool.read_()
    limits = subpool_limits(spool_ptr[0].read_() if spool_ptr else None)
    if spool_ptr:
        mounted_spools[int(spool_ptr)] = (spool_ptr, limits)
    h = sbi.hstate.read_()
    hpage_size = int(huge_page_size(h))
    # The list walker can yield an inode twice before it detects a cycle.
    inodes = {}
    with record_errors(issues, f"sb {int(sb):#x} inode list"):
        head = sb.s_inodes.address_of_()
        for inode in validate_list_for_each_entry("struct inode", head,
                                                  "i_sb_list"):
            with record_errors(issues, f"inode {int(inode):#x}"):
                if not stat.S_ISREG(int(inode.i_mode)):
                    continue
                with record_errors(issues, f"inode {int(inode):#x} i_mmap"):
                    tree = inode.i_mapping.i_mmap
                    # Older kernels use rb_root instead of rb_root_cached.
                    root = getattr(tree, "rb_root", tree)
                    if root.rb_node:
                        mapped_inodes[int(inode)] = (inode, h, root.address_of_())
                inodes[int(inode)] = read_inode(inode, hpage_size,
                                                legacy_map_member, alias_member)
    return int(h), {
        "sb": int(sb),
        "path": init_ns_mount_path(sb),
        **limits,
        "inodes": list(inodes.values()),
    }


def hugetlbfs_superblocks(prog, mounted_spools, mapped_inodes, issues):
    by_hstate = defaultdict(list)
    with record_errors(issues, "hugetlbfs superblocks"):
        head = prog["hugetlbfs_fs_type"].fs_supers.address_of_()
        legacy_map_member = None
        # Compatibility with kernels storing the map in inode.i_data.
        if not prog.type("struct hugetlbfs_inode_info").has_member("resv_map"):
            mapping_type = prog.type("struct address_space")
            if mapping_type.has_member("i_private_data"):
                legacy_map_member = "i_private_data"
            else:
                legacy_map_member = "private_data"
        # d_alias was in a named union on older kernels.
        alias_member = "d_alias"
        try:
            if not prog.type("struct dentry").has_member("d_alias"):
                alias_member = "d_u.d_alias"
        except LookupError:
            pass  # Inode names are optional.
        seen = set()
        for sb in hlist_for_each_entry("struct super_block", head,
                                       "s_instances"):
            addr = int(sb)
            if addr in seen:
                raise ValueError(f"duplicate superblock {addr:#x} in fs_supers")
            seen.add(addr)
            with record_errors(issues, f"sb {addr:#x}"):
                sbi = cast("struct hugetlbfs_sb_info *", sb.s_fs_info.read_())
                if not sbi:
                    continue
                hstate_addr, sb_info = collect_superblock(
                    sb, sbi, legacy_map_member, alias_member, mounted_spools,
                    mapped_inodes, issues)
                by_hstate[hstate_addr].append(sb_info)
    return by_hstate


def owner_vmas(inode, h, root, vm_hugetlb, vm_mayshare):
    order = int(h.order)
    hpage_size = int(huge_page_size(h))
    seen = set()
    # Visit each node before its children so a cycle is caught on entry.
    for vma in rbtree_preorder_for_each_entry("struct vm_area_struct", root,
                                              "shared.rb"):
        addr = int(vma)
        if addr in seen:
            raise ValueError("duplicate VMA in i_mmap")
        seen.add(addr)
        flags = int(vma.vm_flags)
        if not flags & vm_hugetlb or flags & vm_mayshare:
            continue
        # Fork clears the child's copy of the pointer; the parent stays owner.
        tagged = int(vma.vm_private_data)
        if not tagged & HPAGE_RESV_OWNER:
            continue
        if vma.vm_file.f_mapping != inode.i_mapping:
            raise ValueError("VMA file mapping changed")
        resv_map_addr = tagged & ~HPAGE_RESV_MASK
        vm_start, vm_end = int(vma.vm_start), int(vma.vm_end)
        pgoff = int(vma.vm_pgoff)
        if (vm_start >= vm_end or vm_start % hpage_size
                or vm_end % hpage_size or pgoff % (1 << order)):
            raise ValueError(f"invalid VMA range or offset at {addr:#x}")
        # Half-open [from_index, to_index) in huge-page offsets.
        from_index = pgoff >> order
        vma_pages = (vm_end - vm_start) // hpage_size
        yield {
            "tgid": None,
            "comm": None,
            "mm": int(vma.vm_mm),
            "vm_start": vm_start,
            "vm_end": vm_end,
            "inode": int(inode),
            "sb": int(inode.i_sb),
            "resv_map": resv_map_addr,
            "from_index": from_index,
            "to_index": from_index + vma_pages,
            "vma_pages": vma_pages,
        }


def vma_flag_mask(prog, bit_name, legacy_mask):
    try:
        bit = prog.constant(bit_name)
    except ObjectNotFoundError:
        # Compatibility with older kernels that define these flags as C macros.
        return legacy_mask
    return 1 << int(bit)


def identify_tasks(prog, vmas_by_hstate):
    # A private mapping can outlive the last task using its mm.
    pending = defaultdict(list)
    for mappings in vmas_by_hstate.values():
        for vma in mappings:
            pending[vma["mm"]].append(vma)
    if not pending:
        return
    warnings = []
    with record_errors(warnings, "private tasks"):
        for task in for_each_task(prog):
            with record_errors(warnings, f"task {int(task):#x}"):
                mm = int(task.mm)
                if mm in pending:
                    tgid = int(task.tgid)
                    comm = task.comm.string_().decode(errors="replace")
                    for vma in pending.pop(mm):
                        vma.update(tgid=tgid, comm=comm)
                    if not pending:
                        break
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)


def private_mappings(prog, mapped_inodes, issues):
    by_resv_map, vmas_by_hstate = defaultdict(list), defaultdict(list)
    with record_errors(issues, "private mappings"):
        vm_hugetlb = vma_flag_mask(prog, "VMA_HUGETLB_BIT", 0x00400000)
        vm_mayshare = vma_flag_mask(prog, "VMA_MAYSHARE_BIT", 0x00000080)
        for inode, h, root in mapped_inodes.values():
            with record_errors(issues, f"inode {int(inode):#x} i_mmap"):
                mappings = list(owner_vmas(inode, h, root, vm_hugetlb,
                                           vm_mayshare))
                for vma in mappings:
                    by_resv_map[vma["resv_map"]].append((int(h), vma))
    # Split VMAs can share a resv_map. Count only the entries in each VMA.
    for resv_map_addr, entries in by_resv_map.items():
        with record_errors(issues, f"private resv_map {resv_map_addr:#x}"):
            # During mremap() the old and new VMA can both own one reservation.
            # Check the whole map before attributing any of its pages.
            owners = [vma for _, vma in entries]
            if len(owners) > 1:
                owners.sort(key=lambda v: v["from_index"])
            previous_end = 0
            for vma in owners:
                if vma["from_index"] < previous_end:
                    raise ValueError("overlapping owner VMA file offsets")
                previous_end = vma["to_index"]
                vma["consumed"] = 0
            resv_map = Object(prog, "struct resv_map *", value=resv_map_addr)
            # Both sequences are ordered. A region may span several VMAs.
            i = 0
            for start, end in file_regions(resv_map):
                while i < len(owners):
                    vma = owners[i]
                    from_idx, to_idx = vma["from_index"], vma["to_index"]
                    if from_idx >= end:
                        break
                    if to_idx > start:
                        overlap = min(to_idx, end) - max(from_idx, start)
                        vma["consumed"] += overlap
                    if to_idx > end:
                        break
                    i += 1
            for hstate_addr, vma in entries:
                vma["outstanding"] = vma["vma_pages"] - vma["consumed"]
                vmas_by_hstate[hstate_addr].append(vma)
    identify_tasks(prog, vmas_by_hstate)
    return vmas_by_hstate


def detached_subpools(prog, hstate_addr, mounted_spools, issues):
    found = []
    seen = mounted_spools.keys() | {0}
    with record_errors(issues, f"hstate {hstate_addr:#x} active folios"):
        entry_type = "struct folio"
        tail = None
        try:
            folio_type = prog.type(entry_type)
        except LookupError:
            folio_type = None
        if folio_type is None or not folio_type.has_member("_hugetlb_subpool"):
            # Compatibility with kernels storing the subpool in a tail page.
            entry_type = "struct page"
            tail = int(prog.constant("SUBPAGE_INDEX_SUBPOOL"))

        h = Object(prog, "struct hstate *", value=hstate_addr)
        head = h.hugepage_activelist.address_of_()
        for entry in validate_list_for_each_entry(entry_type, head, "lru"):
            try:
                if tail is None:
                    spool_ptr = int(entry._hugetlb_subpool)
                else:
                    spool_ptr = int(entry[tail].private)
                if spool_ptr in seen:
                    continue
                seen.add(spool_ptr)
                spool = Object(prog, "struct hugepage_subpool *",
                               value=spool_ptr)[0].read_()
                if spool.count == 0 and spool.min_hpages != -1:
                    found.append({
                        "subpool": spool_ptr,
                        "folio": int(entry),
                        **subpool_limits(spool),
                    })
            except Exception as err:
                issues.append(f"folio {int(entry):#x}: {error_text(err)}")
    return found


def read_hstate_counters(prog):
    counters = {}
    for h in for_each_hstate(prog):
        counters[int(h)] = {
            "hstate": int(h),
            "size_kib": int(huge_page_size(h)) // 1024,
            "nr_huge_pages": int(h.nr_huge_pages),
            "free_huge_pages": int(h.free_huge_pages),
            "resv_huge_pages": int(h.resv_huge_pages),
        }
    return counters


def reconcile_hstate(prog, hstate_addr, counters, superblocks, mappings,
                     mounted_spools, issues):
    inodes = [inode for sb in superblocks for inode in sb["inodes"]]
    inode_resv = sum(inode["outstanding"] or 0 for inode in inodes)
    private_resv = sum(vma["outstanding"] for vma in mappings)
    mounted_resv = sum(sb["rsv_hpages"] for sb in superblocks)

    active = counters["nr_huge_pages"] - counters["free_huge_pages"]
    detached = []
    # Pinned folios can keep a subpool alive after unmount.
    if active > 0:
        detached = detached_subpools(prog, hstate_addr, mounted_spools, issues)
    detached_resv = sum(sp["rsv_hpages"] for sp in detached)
    attributed = inode_resv + private_resv + mounted_resv + detached_resv
    unattributed = counters["resv_huge_pages"] - attributed

    subpools = superblocks + detached
    # Lower bound: assume every in-use page counts toward a subpool minimum.
    resv_floor = max(0, sum(sp["min_hpages"] for sp in subpools) - active)
    floor_shortfall = max(0, resv_floor - counters["resv_huge_pages"])

    result = {
        **counters,
        "inode_resv": inode_resv,
        "private_resv": private_resv,
        "mounted_resv": mounted_resv,
    }
    if detached:
        result["detached_resv"] = detached_resv
    result.update({
        "attributed": attributed,
        "unattributed": unattributed,
        "resv_floor": resv_floor,
        "floor_shortfall": floor_shortfall,
        "superblocks": superblocks,
        "private_mappings": mappings,
    })
    if detached:
        result["detached_subpools"] = detached

    mismatch = (unattributed != 0 or floor_shortfall > 0
                or any(sp["min_shortfall"] for sp in subpools)
                or any("excess" in inode for inode in inodes))
    return result, mismatch


def collect(prog):
    live = bool(prog.flags & ProgramFlags.IS_LIVE)
    issues, results = [], []
    counters = {}
    with record_errors(issues, "hstates"):
        counters = read_hstate_counters(prog)
    mounted_spools = {}
    mismatch = False
    if counters:
        mapped_inodes = {}
        superblocks = hugetlbfs_superblocks(prog, mounted_spools, mapped_inodes,
                                            issues)
        private = private_mappings(prog, mapped_inodes, issues)
        for hstate_addr, state in sorted(counters.items(),
                                         key=lambda item: item[1]["size_kib"]):
            result, has_diff = reconcile_hstate(prog, hstate_addr, state,
                                                superblocks[hstate_addr],
                                                private[hstate_addr],
                                                mounted_spools, issues)
            results.append(result)
            mismatch |= has_diff
        if live:
            # Reservations can move out of a subpool minimum without
            # changing the global counters.
            for addr, (spool, limits) in mounted_spools.items():
                with record_errors(issues, f"subpool {addr:#x} recheck"):
                    if subpool_limits(spool[0].read_()) != limits:
                        issues.append(f"subpool {addr:#x} changed during scan")
            with record_errors(issues, "hstates recheck"):
                if counters != read_hstate_counters(prog):
                    issues.append("pool counters changed during scan")
    elif not issues:
        issues.append("no hstates (CONFIG_HUGETLBFS / debuginfo?)")
    status = "mismatch" if mismatch else "ok"
    return {
        "source": "live" if live else "dump",
        "status": "incomplete" if issues else status,
        "issues": issues,
        "hstates": results,
    }


def print_report(report):
    note = ", non-atomic" if report["source"] == "live" else ""
    print("source={source} status={status} "
          "(counts in huge pages{note})".format(note=note, **report))
    for hstate in report["hstates"]:
        print("\n{size_kib} KiB: nr_huge_pages={nr_huge_pages} "
              "free_huge_pages={free_huge_pages} "
              "resv_huge_pages={resv_huge_pages}".format(**hstate))
        extra = (" detached_resv={detached_resv}".format(**hstate)
                 if "detached_resv" in hstate else "")
        print("  inode_resv={inode_resv} private_resv={private_resv} "
              "mounted_resv={mounted_resv}{extra}".format(extra=extra,
                                                          **hstate))
        print("  attributed={attributed} unattributed={unattributed:+d} "
              "resv_floor={resv_floor} "
              "floor_shortfall={floor_shortfall}".format(**hstate))
        for sb in hstate["superblocks"]:
            inodes = [inode for inode in sb["inodes"]
                      if inode["outstanding"] != 0]
            if not (inodes or sb["min_hpages"] or sb["rsv_hpages"]
                    or sb["min_shortfall"]):
                continue
            path_str = (" path={!r}".format(sb["path"])
                        if sb["path"] is not None else "")
            print("  sb={sb:#x}{path_str} min_hpages={min_hpages} "
                  "rsv_hpages={rsv_hpages}".format(path_str=path_str, **sb))
            if sb["min_shortfall"]:
                print("    min_shortfall={min_shortfall} "
                      "used_hpages={used_hpages}".format(**sb))
            for inode in inodes:
                tail = ("excess={excess}".format(**inode)
                        if "excess" in inode
                        else "outstanding={outstanding}".format(**inode))
                print("    ino={ino} name={name!r} "
                      "resv_map_pages={resv_map_pages} "
                      "instantiated={instantiated} "
                      "{tail}".format(tail=tail, **inode))
        for vma in hstate["private_mappings"]:
            if vma["outstanding"]:
                owner = ("tgid={tgid} comm={comm!r}" if vma["tgid"] is not None
                         else "mm={mm:#x}").format(**vma)
                print("  {owner} vma={vm_start:#x}-{vm_end:#x} "
                      "consumed={consumed} outstanding={outstanding}"
                      .format(owner=owner, **vma))
        for sp in hstate.get("detached_subpools", ()):
            print("  detached subpool={subpool:#x} min_hpages={min_hpages} "
                  "rsv_hpages={rsv_hpages}".format(**sp))
            short = (" min_shortfall={min_shortfall} "
                     "used_hpages={used_hpages}".format(**sp)
                     if sp["min_shortfall"] else "")
            print("    folio={folio:#x}{short}".format(short=short, **sp))
    for issue in report["issues"]:
        print("  incomplete: {}".format(issue))


def main():
    parser = argparse.ArgumentParser(
        usage="drgn -k %(prog)s [--json]\n"
              "       drgn -c vmcore -s vmlinux %(prog)s [--json]",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--json", action="store_true",
                        help="print the full report as JSON")
    args = parser.parse_args()
    report = collect(prog)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return {"ok": 0, "mismatch": 1, "incomplete": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
