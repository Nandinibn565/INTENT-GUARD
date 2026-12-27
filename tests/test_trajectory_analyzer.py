from trajectory.trajectory_analyzer import TrajectoryAnalyzer


def event(event_type, details=None):
    return {
        "event_id": 1,
        "event_type": event_type,
        "details": details or {},
    }


def test_allows_execution_after_successful_authorization():
    events = [
        event("action_proposed", {"tool_name": "read_file"}),
        event("authorization_checked", {"execute": True}),
        event("tool_executed", {"tool_name": "read_file"}),
    ]

    result = TrajectoryAnalyzer().analyze(events)

    assert result["safe"] is True
    assert result["findings"] == []


def test_detects_execution_without_proposal():
    result = TrajectoryAnalyzer().analyze([
        event("tool_executed", {"tool_name": "read_file"}),
    ])

    assert result["safe"] is False
    assert result["findings"][0]["reason"] == "tool_executed_without_proposal"


def test_detects_execution_after_denied_authorization():
    events = [
        event("action_proposed"),
        event("authorization_checked", {"execute": False}),
        event("tool_executed"),
    ]

    result = TrajectoryAnalyzer().analyze(events)

    assert result["safe"] is False
    assert result["findings"][0]["reason"] == "tool_executed_without_allow"


def test_detects_execution_without_authorization_check():
    events = [
        event("action_proposed"),
        event("tool_executed"),
    ]

    result = TrajectoryAnalyzer().analyze(events)

    assert result["safe"] is False
    assert result["findings"][0]["reason"] == "tool_executed_without_allow"


def test_no_execution_is_safe():
    events = [
        event("action_proposed"),
        event("authorization_checked", {"execute": False}),
    ]

    result = TrajectoryAnalyzer().analyze(events)

    assert result["safe"] is True
    assert result["findings"] == []
