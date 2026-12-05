import unittest

from mcp_server import build_server


class TestMcpServer(unittest.IsolatedAsyncioTestCase):
    async def test_server_registers_and_calls_emulator_tools(self):
        server = build_server()
        tools = await server.list_tools()
        self.assertIn("emu_create", {tool.name for tool in tools})

        response = await server.call_tool("emu_list_sessions", {})
        self.assertFalse(response.is_error)
        self.assertEqual({"result": {"sessions": []}}, response.structured_content)
