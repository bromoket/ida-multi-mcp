"""Tests for ida_mcp/compat.py version fallbacks (IDA modules stubbed).

The fallback branches exist for IDA 8.3/8.4 and for IDA 9.0 SP0, none of which
can be exercised on a modern IDA install. They are therefore driven here with
stubs that present or withhold the specific attributes each wrapper probes.
"""

import sys
from typing import Any
from unittest.mock import MagicMock

import pytest

_PKG = "ida_multi_mcp.ida_mcp"
_ABSENT = object()


def _mod(name: str) -> Any:
    """A stubbed IDA module. Any: stubs take attributes the real SDK lacks."""
    return sys.modules[name]

_IDA_MODULES = ["idaapi", "ida_bytes", "ida_funcs", "ida_nalt", "ida_typeinf",
                "ida_ida", "ida_hexrays", "ida_entry", "idc", "idautils",
                "ida_frame", "ida_segment"]


def _load_compat(saved, *, kernel_version="9.3", present=(), absent=()):
    """Import a fresh compat with a synthetic IDA surface.

    present/absent name attributes to force onto or off the stub modules,
    as "module.attr".
    """
    def _stub(name, value):
        if name not in saved:
            saved[name] = sys.modules.get(name, _ABSENT)
        sys.modules[name] = value

    for name in _IDA_MODULES:
        _stub(name, MagicMock(name=name))

    sys.modules["idaapi"].get_kernel_version.return_value = kernel_version

    for spec in absent:
        mod, _, attr = spec.partition(".")
        # `del` on a MagicMock marks the attribute as absent, so hasattr() is
        # False, while leaving every other auto-created attribute intact.
        delattr(sys.modules[mod], attr)

    for spec in present:
        mod, _, attr = spec.partition(".")
        setattr(sys.modules[mod], attr, MagicMock(name=spec))

    saved.setdefault(f"{_PKG}.compat", sys.modules.get(f"{_PKG}.compat", _ABSENT))
    sys.modules.pop(f"{_PKG}.compat", None)
    # compat imports only IDA modules, so it can be loaded straight from file
    # without dragging in the package __init__.
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).resolve().parents[1] / "src" / "ida_multi_mcp" / "ida_mcp" / "compat.py"
    spec = importlib.util.spec_from_file_location(f"{_PKG}.compat", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # @dataclass resolves its module through sys.modules
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def load():
    saved = {}
    made = []

    def _factory(**kw):
        mod = _load_compat(saved, **kw)
        made.append(mod)
        return mod

    try:
        yield _factory
    finally:
        for name, previous in saved.items():
            if previous is _ABSENT:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


def test_version_parsing_handles_service_packs(load):
    compat = load(kernel_version="9.0sp1")
    assert compat.IDA_VERSION[:2] == (9, 0)
    assert compat.IDA_GE_90 and compat.IDA_GE_85 and compat.IDA_GE_84


def test_unparseable_version_does_not_crash_import(load):
    """get_kernel_version() is an SDK call; a surprising value must not brick us."""
    compat = load(kernel_version="not-a-version")
    assert compat.IDA_VERSION == (0, 0, 0)
    # Dispatch is by hasattr, so a modern API is still selected.
    compat.inf_get_min_ea()
    sys.modules["ida_ida"].inf_get_min_ea.assert_called_once()


def test_inf_accessors_prefer_ida_ida(load):
    compat = load()
    compat.inf_get_min_ea()
    compat.inf_get_max_ea()
    compat.inf_get_omin_ea()
    compat.inf_get_omax_ea()
    for name in ("inf_get_min_ea", "inf_get_max_ea", "inf_get_omin_ea", "inf_get_omax_ea"):
        getattr(sys.modules["ida_ida"], name).assert_called_once()


def test_inf_accessors_fall_back_to_inf_structure_on_pre_85(load):
    """IDA < 8.5 has no ida_ida.inf_get_*; the legacy struct carries the fields."""
    compat = load(kernel_version="8.3", absent=("ida_ida.inf_get_min_ea",))
    idaapi = sys.modules["idaapi"]
    idaapi.get_inf_structure.return_value.min_ea = 0x400000
    assert compat.inf_get_min_ea() == 0x400000


def test_get_ordinal_limit_falls_back_to_ordinal_qty(load):
    """get_ordinal_limit arrived in 8.4; before that it was get_ordinal_qty."""
    compat = load(kernel_version="8.3", absent=("ida_typeinf.get_ordinal_limit",))
    sys.modules["ida_typeinf"].get_ordinal_qty.return_value = 42
    assert compat.get_ordinal_limit() == 42


def test_get_func_name_falls_back_when_method_missing(load):
    """func_t.get_name arrived in 8.5 and is absent in IDA 9.0 SP0."""
    compat = load()
    func = MagicMock(spec=["start_ea"])
    func.start_ea = 0x1000
    sys.modules["ida_funcs"].get_func_name.return_value = "sub_1000"
    assert compat.get_func_name(func) == "sub_1000"
    sys.modules["ida_funcs"].get_func_name.assert_called_once_with(0x1000)


def test_tinfo_get_udm_uses_modern_api_when_present(load):
    compat = load()
    tif = MagicMock()
    tif.get_udm.return_value = (3, "udm")
    assert compat.tinfo_get_udm(tif, "field") == (3, "udm")


def test_tinfo_get_udm_falls_back_to_find_udm(load):
    """IDA 9.0 SP0 dropped tinfo_t.get_udm; find_udm + get_udm_by_tid stands in."""
    compat = load()
    tif = MagicMock(spec=["find_udm", "get_udm_tid", "get_udm_by_tid"])
    tif.find_udm.return_value = 2
    tif.get_udm_tid.return_value = 0xAB

    udm = sys.modules["ida_typeinf"].udm_t.return_value
    udm.name = "field"

    idx, got = compat.tinfo_get_udm(tif, "field")
    assert idx == 2 and got is udm
    tif.get_udm_by_tid.assert_called_once_with(udm, 0xAB)


def test_tinfo_get_udm_reports_missing_member(load):
    compat = load()
    tif = MagicMock(spec=["find_udm"])
    tif.find_udm.return_value = -1
    assert compat.tinfo_get_udm(tif, "nope") == (-1, None)


def test_tinfo_get_udm_treats_unpopulated_udm_as_missing(load):
    """get_udm_by_tid returns 0 on success, so trust udm.name, not the rc."""
    compat = load()
    tif = MagicMock(spec=["find_udm", "get_udm_tid", "get_udm_by_tid"])
    tif.find_udm.return_value = 1
    sys.modules["ida_typeinf"].udm_t.return_value.name = ""
    assert compat.tinfo_get_udm(tif, "field") == (-1, None)


def test_missing_required_apis_flags_ida_90_sp0(load):
    """9.0 SP0 shipped without methods 8.5 added and 9.0 SP1 restored."""
    compat = load(
        kernel_version="9.0",
        absent=("ida_typeinf.tinfo_t",),
    )
    _mod("ida_typeinf").tinfo_t = lambda: MagicMock(spec=[])
    _mod("ida_funcs").func_t = lambda: MagicMock(spec=[])
    missing = compat.missing_required_apis()
    assert set(missing) == {"func_t.get_name", "func_t.get_prototype", "tinfo_t.get_udm"}
    with pytest.raises(RuntimeError, match="9.0 SP1"):
        compat.assert_supported_ida()


def test_missing_required_apis_silent_on_old_ida(load):
    """Pre-9.0 legitimately lacks these; the fallbacks cover it, so stay quiet."""
    compat = load(kernel_version="8.3")
    _mod("ida_funcs").func_t = lambda: MagicMock(spec=[])
    _mod("ida_typeinf").tinfo_t = lambda: MagicMock(spec=[])
    assert compat.missing_required_apis() == []
    compat.assert_supported_ida()


def test_missing_required_apis_silent_on_healthy_ida(load):
    compat = load(kernel_version="9.3")
    assert compat.missing_required_apis() == []
    compat.assert_supported_ida()


# ---------------------------------------------------------------------------
# Binary search: ida_bytes.bin_search drifted in IDA 9.0
# ---------------------------------------------------------------------------
# Verified live on IDA 9.5: bin_search(start, end, compiled_vec, flags) returns
# a tuple (ea, index), and the raw (bytes, mask, len, flags) overload raises
# TypeError ("Wrong number or type of arguments"). find_bytes is the 9.x API.


def test_find_bytes_masked_uses_find_bytes_on_9x(load):
    compat = load(kernel_version="9.5")
    ida_bytes = sys.modules["ida_bytes"]
    ida_bytes.find_bytes.return_value = 0x1169

    ea = compat.find_bytes_masked(0x1000, 0x5000, b"\x55\x48", b"\xff\xff")

    assert ea == 0x1169
    ida_bytes.find_bytes.assert_called_once()
    args, kwargs = ida_bytes.find_bytes.call_args
    assert args[:2] == (b"\x55\x48", 0x1000)
    assert kwargs["range_end"] == 0x5000 and kwargs["mask"] == b"\xff\xff"
    ida_bytes.bin_search.assert_not_called()


def test_find_bytes_masked_unwraps_bin_search_tuple_on_8x(load):
    compat = load(kernel_version="8.4")
    ida_bytes = sys.modules["ida_bytes"]
    ida_bytes.bin_search.return_value = (0x2222, 0)  # tuple shape, defensively

    assert compat.find_bytes_masked(0x1000, 0x5000, b"\x90", b"\xff") == 0x2222
    ida_bytes.bin_search.assert_called_once_with(
        0x1000, 0x5000, b"\x90", b"\xff", 1, compat.DEFAULT_SEARCH_FLAGS
    )
    ida_bytes.find_bytes.assert_not_called()


def test_find_pattern_passes_wildcards_to_find_bytes_on_9x(load):
    compat = load(kernel_version="9.5")
    ida_bytes = sys.modules["ida_bytes"]
    ida_bytes.find_bytes.return_value = 0x3333

    assert compat.find_pattern(0x1000, 0x5000, "48 8B ?? ??") == 0x3333
    args, kwargs = ida_bytes.find_bytes.call_args
    assert args[:2] == ("48 8B ?? ??", 0x1000) and kwargs["range_end"] == 0x5000
    ida_bytes.bin_search.assert_not_called()


def test_find_pattern_8x_returns_badaddr_when_pattern_does_not_parse(load):
    compat = load(kernel_version="8.4")
    ida_bytes = sys.modules["ida_bytes"]
    ida_bytes.compiled_binpat_vec_t.return_value = []  # nothing parsed
    _mod("idaapi").BADADDR = 0xFFFFFFFFFFFFFFFF

    assert compat.find_pattern(0x1000, 0x5000, "ZZ") == 0xFFFFFFFFFFFFFFFF
    ida_bytes.bin_search.assert_not_called()


def test_find_pattern_8x_unwraps_compiled_bin_search(load):
    compat = load(kernel_version="8.4")
    ida_bytes = sys.modules["ida_bytes"]
    ida_bytes.compiled_binpat_vec_t.return_value = ["parsed"]
    ida_bytes.bin_search.return_value = (0x4444, 0)

    assert compat.find_pattern(0x1000, 0x5000, "90 90") == 0x4444


def test_find_bytes_masked_8x_defaults_to_a_full_mask(load):
    """The legacy overload needs an explicit mask; None means all bytes count."""
    compat = load(kernel_version="8.4")
    ida_bytes = sys.modules["ida_bytes"]
    ida_bytes.bin_search.return_value = 0x5555

    assert compat.find_bytes_masked(0x1000, 0x5000, b"\x55\x48", None) == 0x5555
    args = ida_bytes.bin_search.call_args[0]
    assert args[3] == b"\xff\xff" and args[4] == 2


# ---------------------------------------------------------------------------
# Address-based API (IDA 9.5): each wrapper prefers the 9.5 call, falls back
# to the pointer-based one, and gives the same answer either way.
# ---------------------------------------------------------------------------

BAD = 0xFFFFFFFFFFFFFFFF

_EA_APIS = [
    "ida_funcs.get_func_start", "ida_funcs.get_func_entry_info", "ida_funcs.get_next_func_ea",
    "ida_funcs.function_item_iterator_t", "ida_funcs.get_func_cmt_ea", "ida_funcs.set_func_cmt_ea",
    "ida_segment.get_segment_info", "ida_segment.get_segment_name",
    "ida_segment.get_first_segment_ea", "ida_segment.get_next_segment_ea",
    "ida_hexrays.decompile_function", "ida_frame.get_func_frame_ea", "ida_frame.define_stkvar_ea",
    "ida_frame.is_funcarg_off_ea", "ida_frame.soff_to_fpoff_ea",
    "ida_frame.set_frame_member_type_ea", "ida_frame.delete_frame_members_ea",
]


def _legacy(load, **kw):
    """compat as on IDA <= 9.4: none of the 9.5 names exist."""
    return load(absent=_EA_APIS, **kw)


def _modern(load):
    compat = load()
    _mod("idaapi").BADADDR = BAD
    compat._BADADDR = BAD
    return compat


def _func_t(start, end, flags=0, frame=0x77):
    return MagicMock(start_ea=start, end_ea=end, flags=flags, frame=frame)


def test_func_at_uses_entry_info_on_95(load):
    compat = _modern(load)
    funcs = _mod("ida_funcs")

    def fill(info, _ea, _flags):
        info.start_ea, info.end_ea = 0x1000, 0x1040
        info.get_flags.return_value, info.get_frame_id.return_value = 0x10, 0x55
        return True

    funcs.get_func_entry_info.side_effect = fill
    info = compat.func_at(0x1010)
    assert (info.start_ea, info.end_ea, info.flags, info.frame, info.size()) == (0x1000, 0x1040, 0x10, 0x55, 0x40)
    funcs.get_func.assert_not_called()
    funcs.get_func_entry_info.side_effect = lambda info, ea, flags: False
    assert compat.func_at(0x9999) is None


def test_func_at_falls_back_to_get_func(load):
    compat = _legacy(load)
    funcs = _mod("ida_funcs")
    funcs.get_func.return_value = _func_t(0x1000, 0x1040, 0x10, 0x55)
    info = compat.func_at(0x1010)
    assert (info.start_ea, info.end_ea, info.flags, info.frame) == (0x1000, 0x1040, 0x10, 0x55)
    funcs.get_func.return_value = None
    assert compat.func_at(0x9999) is None


def test_func_info_name_comes_from_get_func_name(load):
    compat = _legacy(load)
    _mod("ida_funcs").get_func_name.return_value = "parse_packet"
    assert compat.FuncInfo(0x1000, 0x1010, 0, 0).get_name() == "parse_packet"


def test_func_start_both_paths(load):
    compat = _modern(load)
    _mod("ida_funcs").get_func_start.side_effect = lambda ea: 0x1000 if ea < 0x2000 else BAD
    assert compat.func_start(0x1010) == 0x1000 and compat.func_start(0x3000) is None
    compat = _legacy(load)
    _mod("ida_funcs").get_func.side_effect = lambda ea: _func_t(0x1000, 0x2000) if ea < 0x2000 else None
    assert compat.func_start(0x1010) == 0x1000 and compat.func_start(0x3000) is None


def test_force_legacy_env_ignores_95_names(load, monkeypatch):
    monkeypatch.setenv("IDA_MCP_COMPAT_LEGACY", "1")
    compat = load()
    funcs = _mod("ida_funcs")
    funcs.get_func.return_value = _func_t(0x1000, 0x1040)
    assert compat.func_at(0x1010).start_ea == 0x1000
    funcs.get_func_entry_info.assert_not_called()


def test_undeprecated_calls_the_wrapped_function(load):
    """IDA 9.5 wraps deprecated names with functools.wraps; we call through."""
    compat = _legacy(load)
    import functools

    def original(ea):
        return ("original", ea)

    @functools.wraps(original)
    def warns(_ea):
        raise AssertionError("deprecated wrapper must not be called")

    _mod("ida_funcs").get_func = warns
    assert compat.func_t_at(5) == ("original", 5)


def test_functions_walks_next_func_ea_and_keeps_a_function_containing_start(load):
    compat = _modern(load)
    funcs = _mod("ida_funcs")
    starts = [0x1000, 0x1100, 0x1200]

    def chunk_info(out, ea):
        out.start_ea, out.is_tail.return_value = 0x1100, False  # 0x1150 is inside entry chunk of 0x1100
        return ea == 0x1150

    funcs.get_fchunk_info.side_effect = chunk_info
    funcs.get_next_func_ea.side_effect = lambda ea: next((s for s in starts if s > ea), BAD)
    assert list(compat.functions(0x1150, 0x2000)) == [0x1100, 0x1200]
    assert list(compat.functions(0x1180, 0x1200)) == []  # chunk_info false -> next start 0x1200, not < end
    _mod("ida_ida").inf_get_min_ea.return_value, _mod("ida_ida").inf_get_max_ea.return_value = 0, 0x10000
    funcs.get_fchunk_info.side_effect = lambda out, ea: False
    assert list(compat.functions()) == starts


def test_functions_tail_chunk_at_start_is_skipped(load):
    compat = _modern(load)
    funcs = _mod("ida_funcs")

    def chunk_info(out, _ea):
        out.start_ea, out.is_tail.return_value = 0x1500, True
        return True

    funcs.get_fchunk_info.side_effect = chunk_info
    funcs.get_next_func_ea.side_effect = lambda ea: 0x1600 if ea < 0x1600 else BAD
    assert list(compat.functions(0x1510, 0x2000)) == [0x1600]


def test_functions_falls_back_to_idautils(load):
    compat = _legacy(load)
    _mod("idautils").Functions.return_value = iter([1, 2])
    assert list(compat.functions()) == [1, 2]
    _mod("idautils").Functions.assert_called_once_with()


def test_func_items_both_paths(load):
    compat = _modern(load)
    it = _mod("ida_funcs").function_item_iterator_t.return_value
    seq = iter([0x1004, 0x1008])
    current = [0x1000]
    it.set.return_value = True
    it.current.side_effect = lambda: current[0]

    def advance():
        try:
            current[0] = next(seq)
            return True
        except StopIteration:
            return False

    it.next_code.side_effect = advance
    assert list(compat.func_items(0x1000)) == [0x1000, 0x1004, 0x1008]
    it.set.return_value = False
    assert list(compat.func_items(0x9999)) == []
    compat = _legacy(load)
    _mod("idautils").FuncItems.return_value = iter([7])
    assert list(compat.func_items(0x1000)) == [7]


def test_func_comments_both_paths(load):
    compat = _modern(load)
    funcs = _mod("ida_funcs")
    funcs.get_func_cmt_ea.return_value = None
    assert compat.get_func_cmt(0x1000, False) == ""
    funcs.set_func_cmt_ea.return_value = 1
    assert compat.set_func_cmt(0x1000, "hi", True) is True
    funcs.set_func_cmt_ea.assert_called_once_with(0x1000, "hi", True)
    compat = _legacy(load)
    funcs = _mod("ida_funcs")
    funcs.get_func.return_value = None
    assert compat.set_func_cmt(0x1000, "hi", True) is False and compat.get_func_cmt(0x1000, True) == ""
    fn = _func_t(0x1000, 0x1010)
    funcs.get_func.return_value = fn
    funcs.get_func_cmt.return_value = "old"
    assert compat.get_func_cmt(0x1004, True) == "old"
    compat.set_func_cmt(0x1004, "new", False)
    funcs.set_func_cmt.assert_called_once_with(fn, "new", False)


def test_segment_at_both_paths(load):
    compat = _modern(load)
    seg_mod = _mod("ida_segment")

    def fill(info, _ea, _flags):
        info.start_ea, info.end_ea = 0x1000, 0x2000
        info.get_perm.return_value, info.get_name.return_value, info.get_sclass.return_value = 5, ".text", "CODE"
        return True

    seg_mod.get_segment_info.side_effect = fill
    seg = compat.segment_at(0x1500)
    assert (seg.start_ea, seg.end_ea, seg.perm, seg.name, seg.sclass, seg.size()) == (0x1000, 0x2000, 5, ".text", "CODE", 0x1000)
    seg_mod.getseg.assert_not_called()
    compat = _legacy(load)
    seg_mod = _mod("ida_segment")
    seg_mod.getseg.return_value = MagicMock(start_ea=0x1000, end_ea=0x2000, perm=5)
    seg_mod.get_segm_name.return_value, seg_mod.get_segm_class.return_value = ".text", "CODE"
    import dataclasses
    assert dataclasses.astuple(compat.segment_at(0x1500)) == dataclasses.astuple(seg)
    seg_mod.getseg.return_value = None
    assert compat.segment_at(0x9999) is None and compat.segment_name(0x9999) == ""


def test_segments_legacy_iterates_first_next(load):
    compat = _legacy(load)
    seg_mod = _mod("ida_segment")
    segs = {0x1000: MagicMock(start_ea=0x1000, end_ea=0x2000, perm=5), 0x3000: MagicMock(start_ea=0x3000, end_ea=0x3100, perm=6)}
    seg_mod.get_first_seg.return_value = segs[0x1000]
    seg_mod.get_next_seg.side_effect = lambda ea: segs.get(0x3000) if ea == 0x1000 else None
    seg_mod.getseg.side_effect = lambda ea: segs.get(ea)
    seg_mod.get_segm_name.side_effect = lambda s: f"s{s.start_ea:x}"
    seg_mod.get_segm_class.return_value = "DATA"
    assert [(s.start_ea, s.name) for s in compat.segments()] == [(0x1000, "s1000"), (0x3000, "s3000")]


def test_segments_modern_walks_segment_eas(load):
    compat = _modern(load)
    seg_mod = _mod("ida_segment")
    seg_mod.get_first_segment_ea.return_value = 0x1000
    seg_mod.get_next_segment_ea.side_effect = lambda ea: 0x3000 if ea == 0x1000 else BAD

    def fill(info, ea, _flags):
        info.start_ea, info.end_ea = ea, ea + 0x10
        info.get_perm.return_value, info.get_name.return_value, info.get_sclass.return_value = 4, f"s{ea:x}", ""
        return True

    seg_mod.get_segment_info.side_effect = fill
    assert [s.name for s in compat.segments()] == ["s1000", "s3000"]


def test_decompile_function_both_paths(load):
    compat = _modern(load)
    hx = _mod("ida_hexrays")
    compat.decompile_function(0x1000, "hf", 4)
    hx.decompile_function.assert_called_once_with(0x1000, "hf", 4)
    compat = _legacy(load)
    hx = _mod("ida_hexrays")
    compat.decompile_function(0x1000, "hf", 4)
    hx.decompile.assert_called_once_with(0x1000, "hf", 4)


def test_frame_helpers_route_to_ea_variants_on_95(load):
    compat = _modern(load)
    frame = _mod("ida_frame")
    compat.define_stkvar(0x1000, "v", -8, "tif")
    frame.define_stkvar_ea.assert_called_once_with(0x1000, "v", -8, "tif")
    compat.get_func_frame("out", 0x1000)
    frame.get_func_frame_ea.assert_called_once_with("out", 0x1000)
    compat.delete_frame_members(0x1000, -8, -4)
    frame.delete_frame_members_ea.assert_called_once_with(0x1000, -8, -4)
    frame.get_func_frame.assert_not_called()


def test_frame_helpers_legacy_pass_func_t_and_handle_no_function(load):
    compat = _legacy(load)
    funcs, frame = _mod("ida_funcs"), _mod("ida_frame")
    fn = _func_t(0x1000, 0x1100)
    funcs.get_func.return_value = fn
    compat.define_stkvar(0x1010, "v", -8, "tif")
    frame.define_stkvar.assert_called_once_with(fn, "v", -8, "tif")
    compat.get_func_frame("out", 0x1010)
    frame.get_func_frame.assert_called_once_with("out", fn)
    frame.soff_to_fpoff.return_value = -96
    assert compat.soff_to_fpoff(0x1010, 0) == -96
    funcs.get_func.return_value = None
    assert compat.define_stkvar(0x9999, "v", -8, "tif") is False
    assert compat.get_func_frame("out", 0x9999) is False
    assert compat.is_funcarg_off(0x9999, 8) is False
    assert compat.soff_to_fpoff(0x9999, 12) == 12  # 9.5 contract: soff when no function
