from agent.memory.context_manager import ContextManager
from agent.agent_schema import (
    ActionHistoryEntry,
    AgentStateSchema,
    ExecutionContextSchema,
    TaskSchema,
)


def test_schema_snapshot_represents_started_task():
    manager = ContextManager()
    manager.start_task("Read a project file")
    manager.add_pending_step({"step": 1, "description": "Read file"})

    snapshot = manager.get_schema_snapshot()

    assert isinstance(snapshot, ExecutionContextSchema)
    assert isinstance(snapshot.task, TaskSchema)
    assert snapshot.task.goal == "Read a project file"
    assert isinstance(snapshot.state, AgentStateSchema)
    assert snapshot.state.pending_steps[0]["description"] == "Read file"


def test_schema_snapshot_includes_action_history():
    manager = ContextManager()
    manager.start_task("Inspect")
    manager.update_last_action({"tool_name": "read_file", "status": "success"})

    snapshot = manager.get_schema_snapshot()

    assert len(snapshot.action_history) == 1
    assert isinstance(snapshot.action_history[0], ActionHistoryEntry)
    assert snapshot.action_history[0].action["tool_name"] == "read_file"


def test_schema_snapshot_includes_state_transitions():
    manager = ContextManager()
    manager.start_task("Inspect")

    snapshot = manager.get_schema_snapshot()

    assert snapshot.state_transitions
    assert snapshot.state_transitions[0]["to"] == "active"


def test_schema_snapshot_does_not_expose_mutable_context():
    manager = ContextManager()
    manager.start_task("Inspect")
    snapshot = manager.get_schema_snapshot()
    snapshot.state.status = "changed"

    assert manager.get_context()["status"] == "active"
