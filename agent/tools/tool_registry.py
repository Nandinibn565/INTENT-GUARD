class RegisteredTool:
    """Registered tool metadata and optional executable function."""

    def __init__(self, name, description, function=None):
        self.name = name
        self.description = description
        self.function = function

    def __getitem__(self, key):
        if key not in ("name", "description"):
            raise KeyError(key)
        return getattr(self, key)


class ToolRegistry:
    def __init__(self):
        self.tools = {}

    def register_tool(self, name, description, function=None):
        if not name or not description:
            raise ValueError("Tool name and description are required.")
        if function is not None and not callable(function):
            raise TypeError("Tool function must be callable.")

        tool = RegisteredTool(name, description, function)
        self.tools[name] = tool
        return tool

    def register(self, name, function, description=None):
        if not callable(function):
            raise TypeError("Tool function must be callable.")
        return self.register_tool(
            name,
            description or f"Execute {name}",
            function=function,
        )

    def get_tool(self, name):
        return self.tools.get(name)

    def get(self, name):
        """Return an executable tool; fail closed if it is unavailable."""
        tool = self.tools.get(name)
        if tool is None or not callable(tool.function):
            raise KeyError(name)
        return tool

    def list_tools(self):
        return list(self.tools.values())

    def find_tool(self, keyword):
        keyword = keyword.lower()
        return [
            tool
            for tool in self.tools.values()
            if keyword in tool.name.lower()
            or keyword in tool.description.lower()
        ]
