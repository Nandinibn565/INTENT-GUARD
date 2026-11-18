from agent.tools.tool_registry import ToolRegistry

registry = ToolRegistry()

registry.register_tool("email", "Send and manage emails")
registry.register_tool("calendar", "Create and manage calendar events")

print("Available tools:")
print(registry.list_tools())

print("\nSearch result:")
print(registry.find_tool("email"))
