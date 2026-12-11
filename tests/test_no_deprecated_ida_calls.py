"""Keep IDA 9.5-deprecated APIs behind compat.

IDA 9.5 deprecated the pointer-returning lookups (get_func, getseg, ...) and the
ida_frame helpers that take a func_t. Each still works but prints a
DeprecationWarning, and so do idautils.Functions/FuncItems and idc's function
comment helpers, which call them internally. compat.py picks the 9.5 API when
present and the old one otherwise; everything else must go through it, or the
warnings come back on 9.5 and the code breaks once IDA drops the old names.
Static AST check, no IDA needed.
"""

import ast
import pathlib

import pytest

_PKG = pathlib.Path(__file__).resolve().parents[1] / "src" / "ida_multi_mcp" / "ida_mcp"

# module -> names that must not be called outside compat.py
_BANNED = {
    "ida_funcs": {"get_func", "getn_func", "get_next_func", "get_prev_func", "get_fchunk",
                  "get_func_cmt", "set_func_cmt", "func_item_iterator_t", "func_tail_iterator_t"},
    "ida_segment": {"getseg", "getnseg", "get_segm_name", "get_first_seg", "get_next_seg",
                    "get_prev_seg", "get_last_seg", "get_segm_by_name", "get_segm_class"},
    "ida_frame": {"get_func_frame", "define_stkvar", "is_funcarg_off", "soff_to_fpoff",
                  "set_frame_member_type", "delete_frame_members", "get_spd", "get_sp_delta",
                  "get_frame_size", "frame_off_args", "frame_off_lvars", "lvar_off"},
    "ida_hexrays": {"decompile_func"},
    "idautils": {"Functions", "FuncItems", "Chunks"},
    "idc": {"set_func_cmt", "get_func_cmt"},
}
# idaapi re-exports every ida_* module.
_BANNED["idaapi"] = set().union(*(v for k, v in _BANNED.items() if k.startswith("ida_")))


def _sources():
    files = sorted(_PKG.glob("*.py")) + sorted((_PKG / "tests").glob("*.py"))
    return [f for f in files if f.name != "compat.py"]


@pytest.mark.parametrize("path", _sources(), ids=lambda p: p.name)
def test_no_direct_deprecated_ida_calls(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    hits = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.attr in _BANNED.get(node.value.id, ())):
            hits.append(f"{path.name}:{node.lineno} {node.value.id}.{node.attr}")
    assert not hits, "use the compat wrapper instead:\n" + "\n".join(hits)


def test_guard_is_live():
    """The scan sees the package (guards against a path refactor emptying it)."""
    assert len(_sources()) > 20
