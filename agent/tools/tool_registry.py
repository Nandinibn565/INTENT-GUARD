class ToolRegistry:
    def __init__(self):
        self.tools = {}

    def register_tool(self, name, description):
        if not name or not description:
            raise ValueError("Tool name and description are required.")

        self.tools[name] = {"name": name, "description": description}

    def get_tool(self, name):
        return self.tools.get(name)

    def list_tools(self):
        return list(self.tools.values())

    def find_tool(self, keyword):
        keyword = keyword.lower()

        return [
            tool
            for tool in self.tools.values()
            if keyword in tool["name"].lower() or keyword in tool["description"].lower()
        ]
