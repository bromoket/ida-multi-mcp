"""Tests for the two zeromcp copies (vendor=stdio router, ida_mcp=HTTP plugin).

The copies are intentionally separate (the router must not import IDA deps),
but shared MCP behavior must stay mirrored. These tests pin the behaviors that
were previously out of sync.
"""

import io
import sys
import types
from unittest.mock import MagicMock

import pytest

from ida_multi_mcp.vendor.zeromcp import McpServer as VendorMcpServer


# ---------------------------------------------------------------------------
# stdio() oversized-line handling (router transport)
# ---------------------------------------------------------------------------

class TestStdioOversizedLine:
    def test_oversized_line_returns_error_not_silent_drop(self):
        srv = VendorMcpServer("test")
        srv._STDIO_MAX_LINE = 16  # tiny limit for the test
        oversized = b'{"jsonrpc":"2.0","method":"ping","id":1,"pad":"' + b"A" * 200 + b'"}\n'
        stdin = io.BytesIO(oversized)
        stdout = io.BytesIO()

        srv.stdio(stdin=stdin, stdout=stdout)

        out = stdout.getvalue()
        # Client must receive a JSON-RPC error rather than nothing (which hangs it).
        assert b"-32600" in out

    def test_normal_line_dispatched(self):
        srv = VendorMcpServer("test")
        srv.registry.methods["ping"] = lambda: "pong"
        stdin = io.BytesIO(b'{"jsonrpc":"2.0","method":"ping","id":1}\n')
        stdout = io.BytesIO()

        srv.stdio(stdin=stdin, stdout=stdout)

        assert b"pong" in stdout.getvalue()


# ---------------------------------------------------------------------------
# notifications/initialized parity
# ---------------------------------------------------------------------------

def _import_ida_mcp_zeromcp():
    """Import the ida_mcp zeromcp copy with IDA modules stubbed."""
    for name in ("idaapi", "ida_kernwin", "idc"):
        sys.modules.setdefault(name, MagicMock())
    # ida_multi_mcp.ida_mcp.__init__ eagerly imports IDA-dependent submodules;
    # stub the package so only the zeromcp subpackage loads.
    pkg = sys.modules.get("ida_multi_mcp.ida_mcp")
    if pkg is None:
        from pathlib import Path
        root = Path(__file__).resolve().parents[1] / "src" / "ida_multi_mcp" / "ida_mcp"
        pkg = types.ModuleType("ida_multi_mcp.ida_mcp")
        pkg.__path__ = [str(root)]
        sys.modules["ida_multi_mcp.ida_mcp"] = pkg
    from ida_multi_mcp.ida_mcp.zeromcp.mcp import McpServer
    return McpServer


class TestNotificationsInitializedParity:
    def test_vendor_registers_handler(self):
        srv = VendorMcpServer("test")
        assert "notifications/initialized" in srv.registry.methods

    def test_ida_mcp_registers_handler(self):
        McpServer = _import_ida_mcp_zeromcp()
        srv = McpServer("test")
        assert "notifications/initialized" in srv.registry.methods

    def test_both_register_cancelled(self):
        McpServer = _import_ida_mcp_zeromcp()
        assert "notifications/cancelled" in VendorMcpServer("t").registry.methods
        assert "notifications/cancelled" in McpServer("t").registry.methods


# ---------------------------------------------------------------------------
# JSON schema generation: typing.Any must not be declared an object
# ---------------------------------------------------------------------------

class TestAnySchema:
    @pytest.mark.parametrize("which", ["vendor", "ida_mcp"])
    def test_any_values_are_unconstrained(self, which):
        from typing import Any

        McpServer = VendorMcpServer if which == "vendor" else _import_ida_mcp_zeromcp()
        srv = McpServer("test")
        assert srv._type_to_json_schema(Any) == {}
        schema = srv._type_to_json_schema(dict[str, Any])
        assert schema == {"type": "object", "additionalProperties": {}}
        # Neighbouring behaviour is unchanged.
        assert srv._type_to_json_schema(dict) == {"type": "object"}
        assert srv._type_to_json_schema(list[str]) == {"type": "array", "items": {"type": "string"}}


@pytest.fixture(params=["vendor", "ida_mcp"])
def cors_handler(request):
    server_type = VendorMcpServer if request.param == "vendor" else _import_ida_mcp_zeromcp()
    handler_type = sys.modules[server_type.__module__].McpHttpRequestHandler
    # Exercise the real response-header serializer in memory; no HTTP listener.
    handler = object.__new__(handler_type)
    handler.request_version = "HTTP/1.1"
    handler._headers_buffer = []
    handler.mcp_server = types.SimpleNamespace(cors_allowed_origins="*")
    return handler


@pytest.mark.parametrize("character", ["\r", "\n", "\x07", "\x7f"])
def test_cors_does_not_serialize_control_characters(cors_handler, character):
    cors_handler.headers = {"Origin": character}
    cors_handler.send_cors_headers(preflight=True)
    assert not cors_handler._headers_buffer


@pytest.mark.parametrize("origin", ["https://example.invalid", "null"])
def test_cors_preserves_valid_origins_in_unrestricted_mode(cors_handler, origin):
    cors_handler.headers = {"Origin": origin}
    cors_handler.send_cors_headers()
    assert cors_handler._headers_buffer == [
        f"Access-Control-Allow-Origin: {origin}\r\n".encode("ascii"),
    ]
