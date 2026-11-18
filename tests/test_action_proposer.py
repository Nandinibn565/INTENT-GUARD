from agent.tools.action_proposer import ActionProposer

proposer = ActionProposer()

proposal = proposer.create_proposal(
    tool_name="email",
    action="send_email",
    parameters={"recipient": "professor@example.com", "subject": "Extension Request"},
)

print("Action Proposal:")
print(proposal)
