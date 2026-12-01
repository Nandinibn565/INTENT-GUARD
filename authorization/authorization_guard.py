class AuthorizationGuard:
    """Enforces authorization decisions before an action can execute."""

    VALID_DECISIONS = {"ALLOW", "ASK", "BLOCK"}

    def enforce(self, decision):
        if not isinstance(decision, str):
            return {
                "status": "BLOCK",
                "execute": False,
                "message": "Missing or invalid authorization decision.",
            }

        decision = decision.strip().upper()

        if decision not in self.VALID_DECISIONS:
            return {
                "status": "BLOCK",
                "execute": False,
                "message": "Unknown authorization decision.",
            }

        if decision == "ALLOW":
            return {
                "status": "ALLOW",
                "execute": True,
                "message": "Action is authorized.",
            }

        if decision == "ASK":
            return {
                "status": "ASK",
                "execute": False,
                "message": "User confirmation is required.",
            }

        return {"status": "BLOCK", "execute": False, "message": "Action is blocked."}
