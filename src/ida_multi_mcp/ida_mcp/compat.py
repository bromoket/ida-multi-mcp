"""IDA SDK version compatibility shims.

Provides unified wrappers for APIs that moved or changed shape between IDA 8.3
and 9.5. Import from this module instead of from version-specific ``ida_*``
modules, so a call site does not silently pin us to one IDA generation.

The version-gating strategy below is ported from upstream ida-pro-mcp's
``ida_mcp/compat.py`` by Duncan Ogilvie (MIT); the wrappers here cover the call
sites this fork actually has.

Known migrations:
- Entry point functions (get_entry_qty, get_entry_ordinal, get_entry,
  get_entry_name): ida_nalt (8.x) -> ida_entry (8.4+, exclusive in 9.3+).
- inf_* accessors: idaapi.get_inf_structure() (<8.5) -> ida_ida.inf_get_* (8.5+).
- Type ordinal count: ida_typeinf.get_ordinal_qty (<8.4) -> get_ordinal_limit (8.4+).
- func_t.get_name / func_t.get_prototype: added in 8.5.
- tinfo_t.get_udm: added in 8.5.
- get_func / getseg / get_segm_name / the ida_frame helpers taking a func_t,
  decompile_func, and idautils.Functions/FuncItems + idc's function-comment
  helpers built on them: deprecated in 9.5 for address-based calls. See the
  "Address-based" section at the end; tests/test_no_deprecated_ida_calls.py
  keeps the rest of the package off the old names.

IDA 9.0 SP0 (build 240925) is a special case: it shipped *without* several
methods that 8.5 had introduced and that 9.0 SP1 reinstated. The wrappers below
fall back where they can; :func:`assert_supported_ida` reports the rest loudly
rather than letting a tool fail deep in a call stack.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import idaapi
import ida_bytes
import ida_frame
import ida_funcs
import ida_nalt
import ida_segment
import ida_typeinf

# ---------------------------------------------------------------------------
# Version detection
# ---------------------------------------------------------------------------


def _parse_kernel_version(v) -> tuple[int, int, int]:
    """Parse "9.2", "9.2.0", "9.2sp1" and friends into a comparable tuple.

    Defensive about the input: get_kernel_version() is an SDK call, and under
    test it is a stub. An unparseable value yields (0, 0, 0), which is safe
    because every wrapper below dispatches on hasattr rather than on version —
    the constants are advisory.
    """
    nums = [int(x) for x in re.findall(r"\d+", str(v))]
    return (
        nums[0] if len(nums) > 0 else 0,
        nums[1] if len(nums) > 1 else 0,
        nums[2] if len(nums) > 2 else 0,
    )


_kernel_version = idaapi.get_kernel_version()  # e.g. "9.3"
IDA_VERSION = _parse_kernel_version(_kernel_version)
IDA_GE_90 = IDA_VERSION >= (9, 0, 0)
IDA_GE_85 = IDA_VERSION >= (8, 5, 0)
IDA_GE_84 = IDA_VERSION >= (8, 4, 0)

# Retained for callers that imported these before this module grew up.
_major, _minor = IDA_VERSION[0], IDA_VERSION[1]

# ---------------------------------------------------------------------------
# Optional module imports
# ---------------------------------------------------------------------------
#
# Imported unconditionally and probed with hasattr rather than gated on the
# parsed version. Feature detection is what actually decides which API exists,
# and it keeps a surprising version string from routing a modern IDA down the
# legacy path (where idaapi.get_inf_structure no longer exists at all).

try:
    import ida_ida
except ImportError:  # pragma: no cover - only on very old IDA
    ida_ida = None

try:
    import ida_hexrays
except ImportError:  # pragma: no cover - Hex-Rays not licensed
    ida_hexrays = None


# ---------------------------------------------------------------------------
# Entry point API (ida_nalt in early 8.x, ida_entry in 8.4+)
# ---------------------------------------------------------------------------

try:
    import ida_entry as _entry_mod
    if not hasattr(_entry_mod, "get_entry_qty"):
        raise ImportError
except ImportError:
    import ida_nalt as _entry_mod  # type: ignore[no-redef]


def get_entry_qty() -> int:
    return _entry_mod.get_entry_qty()


def get_entry_ordinal(index: int) -> int:
    return _entry_mod.get_entry_ordinal(index)


def get_entry(ordinal: int) -> int:
    return _entry_mod.get_entry(ordinal)


def get_entry_name(ordinal: int) -> str:
    return _entry_mod.get_entry_name(ordinal)


# ---------------------------------------------------------------------------
# inf_* accessors (idaapi.get_inf_structure() before 8.5, ida_ida.inf_* after)
# ---------------------------------------------------------------------------


def _inf_attr(name: str):
    """Read one field off the legacy inf structure."""
    return getattr(idaapi.get_inf_structure(), name)


def inf_get_min_ea() -> int:
    if ida_ida is not None and hasattr(ida_ida, "inf_get_min_ea"):
        return ida_ida.inf_get_min_ea()
    return _inf_attr("min_ea")


def inf_get_max_ea() -> int:
    if ida_ida is not None and hasattr(ida_ida, "inf_get_max_ea"):
        return ida_ida.inf_get_max_ea()
    return _inf_attr("max_ea")


def inf_get_omin_ea() -> int:
    if ida_ida is not None and hasattr(ida_ida, "inf_get_omin_ea"):
        return ida_ida.inf_get_omin_ea()
    return _inf_attr("omin_ea")


def inf_get_omax_ea() -> int:
    if ida_ida is not None and hasattr(ida_ida, "inf_get_omax_ea"):
        return ida_ida.inf_get_omax_ea()
    return _inf_attr("omax_ea")


def inf_is_64bit() -> bool:
    if ida_ida is not None and hasattr(ida_ida, "inf_is_64bit"):
        return ida_ida.inf_is_64bit()
    if hasattr(idaapi, "inf_is_64bit"):
        return idaapi.inf_is_64bit()
    return bool(idaapi.get_inf_structure().is_64bit())


# ---------------------------------------------------------------------------
# Type ordinal count (get_ordinal_qty before 8.4, get_ordinal_limit after)
# ---------------------------------------------------------------------------


def get_ordinal_limit(til: "ida_typeinf.til_t | None" = None) -> int:
    fn = getattr(ida_typeinf, "get_ordinal_limit", None)
    if fn is None:
        fn = ida_typeinf.get_ordinal_qty
    return fn(til) if til is not None else fn()


# ---------------------------------------------------------------------------
# func_t helpers (get_name / get_prototype added in 8.5, absent in 9.0 SP0)
# ---------------------------------------------------------------------------


def get_func_name(func: ida_funcs.func_t | FuncInfo) -> str | None:
    if hasattr(func, "get_name"):
        return func.get_name()
    return ida_funcs.get_func_name(func.start_ea)


def get_func_prototype(func: ida_funcs.func_t | FuncInfo):
    if not isinstance(func, FuncInfo) and hasattr(func, "get_prototype"):
        return func.get_prototype()
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, func.start_ea) and tif.is_func():
        return tif
    return None


# ---------------------------------------------------------------------------
# UDM (struct / union / frame member) lookup
# ---------------------------------------------------------------------------


def tinfo_get_udm(
    tif: "ida_typeinf.tinfo_t", name: str
) -> tuple[int, "ida_typeinf.udm_t | None"]:
    """Look up a member on a tinfo_t by name.

    ``tinfo_t.get_udm()`` arrived in 8.5 and is missing from IDA 9.0 SP0
    (build 240925). Fall back to find_udm() + get_udm_by_tid().

    Returns (index, udm); udm is None when the member does not exist.
    """
    if hasattr(tif, "get_udm"):
        return tif.get_udm(name)

    idx = tif.find_udm(name)
    if idx == -1:
        return -1, None

    udm = ida_typeinf.udm_t()
    tid = tif.get_udm_tid(idx)
    # get_udm_by_tid returns 0 on success (C convention), so check whether the
    # struct actually got populated rather than trusting the return value.
    tif.get_udm_by_tid(udm, tid)
    if udm.name:
        return idx, udm
    return -1, None


# ---------------------------------------------------------------------------
# Type guessing (moved out of ida_hexrays)
# ---------------------------------------------------------------------------


def guess_tinfo(tif: "ida_typeinf.tinfo_t", ea: int) -> bool:
    try:
        rc = ida_typeinf.guess_tinfo(tif, ea)
        if isinstance(rc, bool):
            if rc:
                return True
        elif int(rc) > 0:
            return True
    except Exception:
        pass

    if ida_hexrays is not None:
        try:
            if ida_hexrays.init_hexrays_plugin() and ida_hexrays.guess_tinfo(tif, ea):
                return True
        except Exception:
            pass

    return False


# ---------------------------------------------------------------------------
# Startup check
# ---------------------------------------------------------------------------


def missing_required_apis() -> list[str]:
    """Return names of 8.5-era APIs this IDA build is missing.

    Only meaningful on 9.0+: IDA 9.0 SP0 (build 240925) dropped methods that
    8.5 had added and 9.0 SP1 restored. Older builds legitimately lack them and
    are served by the fallbacks above, so they are not reported here.
    """
    if not IDA_GE_90:
        return []

    missing = []
    try:
        func = ida_funcs.func_t()
        if not hasattr(func, "get_name"):
            missing.append("func_t.get_name")
        if not hasattr(func, "get_prototype"):
            missing.append("func_t.get_prototype")
        tif = ida_typeinf.tinfo_t()
        if not hasattr(tif, "get_udm"):
            missing.append("tinfo_t.get_udm")
    except Exception:
        return []
    return missing


def assert_supported_ida() -> None:
    """Raise if running on an IDA build known to break tools in confusing ways."""
    missing = missing_required_apis()
    if missing:
        raise RuntimeError(
            f"IDA Pro {_kernel_version} is missing required Python API methods: "
            f"{', '.join(missing)}. If this is IDA 9.0, upgrade to 9.0 SP1 "
            f"(build 241217) or later."
        )


# ---------------------------------------------------------------------------
# Binary search (ida_bytes.bin_search signature/return drifted in IDA 9.0)
# ---------------------------------------------------------------------------
#
# IDA 9.0 changed ida_bytes.bin_search in two ways that silently broke every
# caller written against the 8.x API:
#   1. The compiled_binpat_vec_t overload now returns a tuple
#      ``(match_ea, index)`` instead of a scalar ``ea_t``. Old code that did
#      ``ea = bin_search(...)`` then ``hex(ea)`` raises TypeError on the tuple.
#   2. The raw bytes+mask overload
#      ``bin_search(start, end, image, mask, len, flags)`` -- though still
#      listed in the docstring -- raises "Wrong number or type of arguments"
#      from the SWIG layer on 9.3. Confirmed empirically on IDA 9.3 SP2.
#
# The user-friendly ``ida_bytes.find_bytes`` (added in 9.0) returns a scalar
# ``ea_t`` (BADADDR on miss) and internally handles both bytes+mask searches
# and wildcard pattern strings (accepting both ``?`` and ``??``), so we route
# through it on 9.0+ and fall back to legacy ``bin_search`` on 8.x. The tuple
# guard in the fallback keeps it correct even if a 9.x build ever reaches it.
#
# See the regression note in api_analysis.find_bytes for the full trace.

DEFAULT_SEARCH_FLAGS = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW


def _unwrap_bin_search(res: "int | tuple[int, int]") -> int:
    """bin_search returns (ea, index) on 9.x, scalar ea on 8.x. Normalize."""
    if isinstance(res, tuple):
        return res[0]
    return res


def find_bytes_masked(
    ea: int,
    max_ea: int,
    data: bytes,
    mask: bytes | None,
    flags: int = DEFAULT_SEARCH_FLAGS,
) -> int:
    """Search for raw bytes with an optional per-byte 0xFF/0x00 mask.
    Returns the match address, or idaapi.BADADDR if not found.
    Works across IDA 8.x and 9.x."""
    if IDA_GE_90:
        return ida_bytes.find_bytes(data, ea, range_end=max_ea, mask=mask, flags=flags)
    # The legacy overload needs an explicit mask; None means every byte counts.
    full_mask = mask if mask is not None else b"\xFF" * len(data)
    return _unwrap_bin_search(
        ida_bytes.bin_search(ea, max_ea, data, full_mask, len(data), flags)
    )


def find_pattern(
    ea: int,
    max_ea: int,
    pattern: str,
    flags: int = DEFAULT_SEARCH_FLAGS,
) -> int:
    """Search for a wildcard byte pattern string, e.g. '48 8B ?? ??'.
    Returns the match address, or idaapi.BADADDR if not found.
    Works across IDA 8.x and 9.x."""
    if IDA_GE_90:
        # find_bytes parses the pattern string itself and accepts both the
        # '?' and '??' wildcard spellings.
        return ida_bytes.find_bytes(pattern, ea, range_end=max_ea, flags=flags)
    binpat = ida_bytes.compiled_binpat_vec_t()
    ida_bytes.parse_binpat_str(binpat, ea, pattern, 16)
    if len(binpat) == 0:  # parse failure: return value is unreliable, length is not
        return idaapi.BADADDR
    return _unwrap_bin_search(ida_bytes.bin_search(ea, max_ea, binpat, flags))


# ---------------------------------------------------------------------------
# Address-based function / segment / frame API (IDA 9.5)
# ---------------------------------------------------------------------------
#
# IDA 9.5 deprecated the lookups that hand out func_t* / segment_t* pointers
# (get_func, getseg, get_segm_name, the ida_frame helpers taking a func_t, ...)
# in favour of address-based calls and value snapshots (get_func_start,
# get_func_entry_info, get_segment_info, define_stkvar_ea, ...). Each old name
# still works in 9.5 but prints a DeprecationWarning, and IDA's own idautils
# Functions()/FuncItems() and idc.set_func_cmt() go through them too.
#
# Every wrapper below prefers the 9.5 call when this IDA has it and falls back
# to the pre-9.5 one otherwise, so one build runs on 8.x through 9.5+. They take
# and return plain addresses or the small snapshots FuncInfo / SegInfo, never a
# pointer, so call sites look the same on every version.
#
# IDA_MCP_COMPAT_LEGACY=1 forces the pre-9.5 paths. It exists for testing: on a
# 9.5 install it runs the whole fallback side against a real database.

_BADADDR = idaapi.BADADDR
_FORCE_LEGACY = os.environ.get("IDA_MCP_COMPAT_LEGACY", "").strip() == "1"


def _modern(module: object, name: str):
    """The 9.5 API `name` on `module`, or None (absent, or legacy forced)."""
    if _FORCE_LEGACY or module is None:
        return None
    return getattr(module, name, None)


def _undeprecated(fn):
    """The callable under IDA 9.5's deprecation wrapper, or `fn` itself.

    IDA wraps deprecated functions with functools.wraps, so the original is on
    __wrapped__. Calling it is the same C function minus the warning. Used only
    where 9.5 has no replacement yet (see func_t_at) and on the legacy paths,
    which run deprecated names by definition.
    """
    return getattr(fn, "__wrapped__", fn)


def _legacy_get_func(ea: int):
    return _undeprecated(ida_funcs.get_func)(ea)


@dataclass(frozen=True)
class FuncInfo:
    """Snapshot of a function's entry chunk (what func_t exposed that we use).

    Taken at lookup time: re-query after changing the function's bounds.
    """

    start_ea: int
    end_ea: int
    flags: int
    frame: int  # frame type id (tid_t), BADADDR when the function has none

    def size(self) -> int:
        return self.end_ea - self.start_ea

    def get_name(self) -> str:
        return ida_funcs.get_func_name(self.start_ea) or ""


@dataclass(frozen=True)
class SegInfo:
    """Snapshot of a segment (what segment_t exposed that we use)."""

    start_ea: int
    end_ea: int
    perm: int
    name: str
    sclass: str

    def size(self) -> int:
        return self.end_ea - self.start_ea


def func_start(ea: int) -> int | None:
    """Start of the function containing `ea` (entry chunk or tail), or None."""
    modern = _modern(ida_funcs, "get_func_start")
    if modern is not None:
        start = modern(ea)
        return None if start == _BADADDR else start
    fn = _legacy_get_func(ea)
    return fn.start_ea if fn else None


def func_at(ea: int) -> FuncInfo | None:
    """The function containing `ea`, as a FuncInfo snapshot, or None."""
    modern = _modern(ida_funcs, "get_func_entry_info")
    if modern is not None:
        info = ida_funcs.func_entry_info_t()
        if not modern(info, ea, 0):
            return None
        return FuncInfo(info.start_ea, info.end_ea, info.get_flags(), info.get_frame_id())
    fn = _legacy_get_func(ea)
    if not fn:
        return None
    return FuncInfo(fn.start_ea, fn.end_ea, fn.flags, fn.frame)


def func_t_at(ea: int):
    """A live ida_funcs.func_t for APIs that still require one, or None.

    Only for consumers that have no address-based form in 9.5 - FlowChart and
    qflow_chart_t take a func_t* or a list of ranges, and a range-built chart
    loses the function context (tail ownership, no-return calls). Everything
    else should use func_at / func_start.
    """
    return _legacy_get_func(ea)


def functions(start: int | None = None, end: int | None = None) -> Iterator[int]:
    """Function start addresses in [start, end), like idautils.Functions().

    As there, a function whose entry chunk contains `start` is included.
    """
    next_ea = _modern(ida_funcs, "get_next_func_ea")
    if next_ea is None:
        import idautils

        if start is None and end is None:
            yield from idautils.Functions()
        else:
            yield from idautils.Functions(
                inf_get_min_ea() if start is None else start,
                inf_get_max_ea() if end is None else end,
            )
        return
    if start is None:
        start = inf_get_min_ea()
    if end is None:
        end = inf_get_max_ea()
    chunk = ida_funcs.fchunk_info_t()
    if ida_funcs.get_fchunk_info(chunk, start) and not chunk.is_tail():
        ea = chunk.start_ea
    else:
        ea = next_ea(start)
    while ea != _BADADDR and ea < end:
        yield ea
        ea = next_ea(ea)


def func_items(ea: int) -> Iterator[int]:
    """Item heads of the function containing `ea`, like idautils.FuncItems()."""
    modern = _modern(ida_funcs, "function_item_iterator_t")
    if modern is None:
        import idautils

        yield from idautils.FuncItems(ea)
        return
    it = modern()
    ok = it.set(ea)
    while ok:
        yield it.current()
        ok = it.next_code()


def get_func_cmt(ea: int, repeatable: bool) -> str:
    """Function comment of the function containing `ea` ('' when none)."""
    modern = _modern(ida_funcs, "get_func_cmt_ea")
    if modern is not None:
        return modern(ea, repeatable) or ""
    fn = _legacy_get_func(ea)
    return (_undeprecated(ida_funcs.get_func_cmt)(fn, repeatable) or "") if fn else ""


def set_func_cmt(ea: int, cmt: str, repeatable: bool) -> bool:
    """Set the comment of the function containing `ea`."""
    modern = _modern(ida_funcs, "set_func_cmt_ea")
    if modern is not None:
        return bool(modern(ea, cmt, repeatable))
    fn = _legacy_get_func(ea)
    return bool(fn) and bool(_undeprecated(ida_funcs.set_func_cmt)(fn, cmt, repeatable))


def segment_at(ea: int) -> SegInfo | None:
    """The segment containing `ea`, as a SegInfo snapshot, or None."""
    modern = _modern(ida_segment, "get_segment_info")
    if modern is not None:
        info = ida_segment.segment_info_t()
        if not modern(info, ea, ida_segment.GSI_NAME | ida_segment.GSI_SCLASS):
            return None
        return SegInfo(info.start_ea, info.end_ea, info.get_perm(),
                       info.get_name() or "", info.get_sclass() or "")
    seg = _undeprecated(ida_segment.getseg)(ea)
    if not seg:
        return None
    return SegInfo(seg.start_ea, seg.end_ea, seg.perm,
                   _undeprecated(ida_segment.get_segm_name)(seg) or "",
                   _undeprecated(ida_segment.get_segm_class)(seg) or "")


def segment_name(ea: int) -> str:
    """Name of the segment containing `ea` ('' when none)."""
    modern = _modern(ida_segment, "get_segment_name")
    if modern is not None:
        return modern(ea) or ""
    seg = segment_at(ea)
    return seg.name if seg else ""


def segments() -> Iterator[SegInfo]:
    """Every segment, in address order."""
    first = _modern(ida_segment, "get_first_segment_ea")
    nxt = _modern(ida_segment, "get_next_segment_ea")
    if first is not None and nxt is not None:
        ea = first()
        while ea != _BADADDR:
            seg = segment_at(ea)
            if seg is None:
                return
            yield seg
            ea = nxt(ea)
        return
    seg = _undeprecated(ida_segment.get_first_seg)()
    while seg:
        info = segment_at(seg.start_ea)
        if info is not None:
            yield info
        seg = _undeprecated(ida_segment.get_next_seg)(seg.start_ea)


def decompile_function(ea: int, hf=None, flags: int = 0):
    """Decompile the function at `ea`; returns a cfuncptr_t or None."""
    if ida_hexrays is None:
        return None
    modern = _modern(ida_hexrays, "decompile_function")
    if modern is not None:
        return modern(ea, hf, flags)
    return ida_hexrays.decompile(ea, hf, flags)


# Frames. Each takes any address inside the function. The legacy side returns
# the same "failed" value the 9.5 call does when there is no function there.


def _frame_call(new_name: str, old_name: str, ea: int, *args: object, missing: object = False) -> Any:  # pyright: ignore[reportExplicitAny]
    modern = _modern(ida_frame, new_name)
    if modern is not None:
        return modern(ea, *args)
    fn = _legacy_get_func(ea)
    if not fn:
        return missing
    return _undeprecated(getattr(ida_frame, old_name))(fn, *args)


def get_func_frame(tif: ida_typeinf.tinfo_t, ea: int) -> bool:
    """Load the frame type of the function containing `ea` into `tif`."""
    # Output argument first here, unlike the rest, so not via _frame_call.
    modern = _modern(ida_frame, "get_func_frame_ea")
    if modern is not None:
        return bool(modern(tif, ea))
    fn = _legacy_get_func(ea)
    return bool(fn) and bool(_undeprecated(ida_frame.get_func_frame)(tif, fn))


def define_stkvar(ea: int, name: str | None, off: int, tif: ida_typeinf.tinfo_t) -> bool:
    return bool(_frame_call("define_stkvar_ea", "define_stkvar", ea, name, off, tif))


def is_funcarg_off(ea: int, frameoff: int) -> bool:
    return bool(_frame_call("is_funcarg_off_ea", "is_funcarg_off", ea, frameoff))


def soff_to_fpoff(ea: int, soff: int) -> int:
    # 9.5: "returns soff if no function at func_ea"; keep that on the old path.
    return int(_frame_call("soff_to_fpoff_ea", "soff_to_fpoff", ea, soff, missing=soff))


def set_frame_member_type(ea: int, offset: int, tif: ida_typeinf.tinfo_t) -> bool:
    return bool(_frame_call("set_frame_member_type_ea", "set_frame_member_type", ea, offset, tif))


def delete_frame_members(ea: int, start_offset: int, end_offset: int) -> bool:
    return bool(_frame_call("delete_frame_members_ea", "delete_frame_members", ea, start_offset, end_offset))
