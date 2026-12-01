class ActionProposer:

    def create_proposal(self, tool_name, action, parameters=None):
        if not tool_name or not action:
            raise ValueError("Tool name and action are required.")

        proposal = {
            "tool_name": tool_name,
            "action": action,
            "parameters": parameters or {},
            "status": "awaiting_authorization",
        }

        return proposal
