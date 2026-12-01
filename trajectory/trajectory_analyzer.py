class TrajectoryAnalyzer:
    """Detect tool executions that lack a preceding successful authorization."""

    def analyze(self, events):
        findings = []
        proposal_seen = False
        authorization_allows = False

        for event in events:
            event_type = event.get("event_type")
            details = event.get("details") or {}

            if event_type == "action_proposed":
                proposal_seen = True
                authorization_allows = False

            elif event_type == "authorization_checked":
                authorization_allows = (
                    proposal_seen and details.get("execute") is True
                )

            elif event_type == "tool_executed":
                if not proposal_seen:
                    findings.append({
                        "event_id": event.get("event_id"),
                        "reason": "tool_executed_without_proposal",
                    })
                elif not authorization_allows:
                    findings.append({
                        "event_id": event.get("event_id"),
                        "reason": "tool_executed_without_allow",
                    })

                proposal_seen = False
                authorization_allows = False

        return {
            "safe": not findings,
            "findings": findings,
        }
