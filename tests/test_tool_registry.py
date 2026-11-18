import unittest

from agent.tools.tool_registry import ToolRegistry


class TestToolRegistry(unittest.TestCase):

    def setUp(self):
        self.registry = ToolRegistry()
        self.registry.register_tool("email", "Send and manage emails")
        self.registry.register_tool("calendar", "Create and manage calendar events")

    def test_register_tool(self):
        tool = self.registry.get_tool("email")

        self.assertIsNotNone(tool)
        self.assertEqual(tool["name"], "email")
        self.assertEqual(tool["description"], "Send and manage emails")

    def test_get_nonexistent_tool(self):
        self.assertIsNone(self.registry.get_tool("browser"))

    def test_list_tools(self):
        tools = self.registry.list_tools()

        self.assertEqual(len(tools), 2)
        self.assertEqual({tool["name"] for tool in tools}, {"email", "calendar"})

    def test_find_tool_by_name(self):
        results = self.registry.find_tool("email")

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["name"], "email")

    def test_find_tool_by_description(self):
        results = self.registry.find_tool("calendar events")

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["name"], "calendar")

    def test_find_tool_is_case_insensitive(self):
        results = self.registry.find_tool("EMAIL")

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["name"], "email")

    def test_empty_tool_name_raises_error(self):
        with self.assertRaises(ValueError):
            self.registry.register_tool("", "Some description")

    def test_empty_description_raises_error(self):
        with self.assertRaises(ValueError):
            self.registry.register_tool("browser", "")


if __name__ == "__main__":
    unittest.main()
