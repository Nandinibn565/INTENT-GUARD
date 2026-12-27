from agent.tools.gemini_cli_adapter import GeminiCLIAdapter


def run_gemini_task(
    agent,
    task,
    tool_registry,
    agent_context=None,
    plan_step=None,
    adapter=None,
):
    """
    Generate a Gemini CLI proposal and route it through
    INTENT-GUARD's existing authorization and execution flow.
    """

    if not isinstance(task, str) or not task.strip():
        raise ValueError("A valid task is required.")

    # Only expose tools that are actually registered and executable.
    registered_tools = [
        tool for tool in tool_registry.list_tools() if callable(tool.function)
    ]

    if not registered_tools:
        raise ValueError("No executable tools are registered.")

    allowed_tool_names = [tool.name for tool in registered_tools]
    tool_descriptions = [
        {"name": tool.name, "description": getattr(tool, "description", "")}
        for tool in registered_tools
    ]

    # Generate the policy using the existing agent workflow.
    task_result = agent.receive_task(task)

    # Ask Gemini CLI for a proposal only.
    adapter = adapter or GeminiCLIAdapter()
    proposal = adapter.propose(
        task=task,
        allowed_tools=allowed_tool_names,
        tool_descriptions=tool_descriptions,
    )

    # Final execution is controlled by INTENT-GUARD.
    execution_result = agent.execute_task_proposal(
        task_result=task_result,
        proposal=proposal,
        tool_registry=tool_registry,
        agent_context=agent_context,
        plan_step=plan_step,
    )

    return {
        "proposal": proposal,
        "execution": execution_result,
    }

