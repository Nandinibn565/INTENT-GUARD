from agent.memory.context_manager import ContextManager

manager = ContextManager()

manager.start_task("Send an email requesting an extension")

manager.update_step("Draft email")
manager.add_completed_step("Analyze user request")
manager.add_pending_step("Submit email action for authorization")

print("Current context:")
print(manager.get_context())
