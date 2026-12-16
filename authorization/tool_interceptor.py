# Runtime tool-call interception mechanism that inspects and authorizes proposed tool calls before execution.
# Works by routing every proposed tool invocation through inspect_action and AuthorizationDecisionEngine, enforcing ALLOW, ASK (with optional human approval callback), and BLOCK before invoking the underlying tool function.
# Related to: uses action_inspector.py, action_schema.py, context_analyzer.py, and decision_engine.py; wrapped by integration.py and demonstrated by demo.py.

from collections.abc import Callable
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from authorization.action_inspector import inspect_action
from authorization.action_schema import (
    AuthorizationDecision,
    DecisionType,
    IntentProfile,
)
from authorization.context_analyzer import ExecutionContext
from authorization.decision_engine import AuthorizationDecisionEngine


class ToolAuthorizationBlockedError(PermissionError):
    """Raised in strict enforcement mode when a proposed tool call is blocked."""

    # Stores the blocking AuthorizationDecision and formats a PermissionError message.
    def __init__(self, decision: AuthorizationDecision, message: str | None = None) -> None:
        self.decision = decision
        super().__init__(
            message or f"Tool '{decision.action.tool_name}' blocked: {decision.reason}"
        )


class HumanApprovalRequiredError(ToolAuthorizationBlockedError):
    """Raised in strict enforcement mode when an ASK decision is unapproved or denied."""

    # Stores the ASK AuthorizationDecision when strict mode blocks unapproved execution.
    def __init__(self, decision: AuthorizationDecision, message: str | None = None) -> None:
        super().__init__(
            decision,
            message
            or f"Tool '{decision.action.tool_name}' requires human approval: {decision.reason}",
        )


class InterceptionStatus(str, Enum):
    EXECUTED = "executed"
    APPROVED_AND_EXECUTED = "approved_and_executed"
    AWAITING_APPROVAL = "awaiting_approval"
    DENIED_BY_HUMAN = "denied_by_human"
    BLOCKED = "blocked"
    EXECUTION_ERROR = "execution_error"


class InterceptionResult(BaseModel):
    """Outcome of intercepting a single proposed tool call at runtime."""

    status: InterceptionStatus
    executed: bool
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    decision: AuthorizationDecision
    tool_output: Any = None
    error: str | None = None
    human_approved: bool | None = None


class ToolInterceptor:
    """Pre-execution runtime security gate for AI agent tool calls.

    Guarantees that no tool function executes unless authorization returns ALLOW,
    or returns ASK and receives explicit confirmation via `approval_callback`.
    """

    # Configures the interceptor with an IntentProfile, decision engine, approval callback, and enforcement mode.
    def __init__(
        self,
        intent_profile: IntentProfile,
        decision_engine: AuthorizationDecisionEngine | None = None,
        approval_callback: Callable[[AuthorizationDecision], bool] | None = None,
        raise_on_block: bool = False,
        auto_update_context: bool = True,
    ) -> None:
        self.intent_profile = intent_profile
        self.decision_engine = decision_engine or AuthorizationDecisionEngine()
        self.approval_callback = approval_callback
        self.raise_on_block = raise_on_block
        self.auto_update_context = auto_update_context
        self._registered_tools: dict[str, Callable[..., Any]] = {}
        self._history: list[InterceptionResult] = []

    # Registers a named Python callable so execute() can authorize and run it on demand.
    def register_tool(self, tool_name: str, tool_fn: Callable[..., Any]) -> None:
        """Register a callable tool to be invoked only after authorization passes."""
        if not tool_name or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        if not callable(tool_fn):
            raise TypeError("tool_fn must be callable")
        self._registered_tools[tool_name.strip()] = tool_fn

    # Inspects raw arguments and runs the AuthorizationDecisionEngine without invoking any tool function.
    def inspect_and_authorize(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        execution_context: ExecutionContext | None = None,
    ) -> AuthorizationDecision:
        """Inspect and authorize a proposed tool call without executing it."""
        args = dict(arguments or {})
        action = inspect_action(tool_name, args)
        return self.decision_engine.authorize(
            action=action,
            intent_profile=self.intent_profile,
            execution_context=execution_context,
        )

    # Safely calls tool_fn(**arguments) and returns (output, error_string) without crashing the interceptor.
    def _invoke_tool(
        self,
        tool_fn: Callable[..., Any] | None,
        arguments: dict[str, Any],
    ) -> tuple[Any, str | None]:
        if tool_fn is None:
            return None, None
        try:
            return tool_fn(**arguments), None
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"

    # Appends executed action details and tool outputs to ExecutionContext when auto_update_context is enabled.
    def _record_context_update(
        self,
        execution_context: ExecutionContext | None,
        tool_name: str,
        arguments: dict[str, Any],
        tool_output: Any,
    ) -> None:
        if not self.auto_update_context or execution_context is None:
            return
        execution_context.current_step += 1
        execution_context.previous_actions.append(
            {
                "step": execution_context.current_step,
                "tool_name": tool_name,
                "parameters": dict(arguments),
            }
        )
        if tool_output is not None:
            execution_context.tool_outputs.append(
                {
                    "step": execution_context.current_step,
                    "tool": tool_name,
                    "output": tool_output,
                }
            )

    # Enforces BLOCK, ASK (via approval_callback), or ALLOW on an AuthorizationDecision before executing tool_fn.
    def enforce_decision(
        self,
        decision: AuthorizationDecision,
        tool_fn: Callable[..., Any] | None = None,
        execution_context: ExecutionContext | None = None,
    ) -> InterceptionResult:
        """Enforce a pre-computed AuthorizationDecision before invoking tool_fn."""
        tool_name = decision.action.tool_name
        args = dict(decision.action.parameters)

        if decision.decision == DecisionType.BLOCK:
            result = InterceptionResult(
                status=InterceptionStatus.BLOCKED,
                executed=False,
                tool_name=tool_name,
                arguments=args,
                decision=decision,
                human_approved=None,
            )
            self._history.append(result)
            if self.raise_on_block:
                raise ToolAuthorizationBlockedError(decision)
            return result

        if decision.decision == DecisionType.ASK:
            if self.approval_callback is None:
                result = InterceptionResult(
                    status=InterceptionStatus.AWAITING_APPROVAL,
                    executed=False,
                    tool_name=tool_name,
                    arguments=args,
                    decision=decision,
                    human_approved=None,
                )
                self._history.append(result)
                if self.raise_on_block:
                    raise HumanApprovalRequiredError(decision)
                return result

            approved = bool(self.approval_callback(decision))
            if not approved:
                result = InterceptionResult(
                    status=InterceptionStatus.DENIED_BY_HUMAN,
                    executed=False,
                    tool_name=tool_name,
                    arguments=args,
                    decision=decision,
                    human_approved=False,
                )
                self._history.append(result)
                if self.raise_on_block:
                    raise HumanApprovalRequiredError(
                        decision,
                        f"Human denied execution of tool '{tool_name}': {decision.reason}",
                    )
                return result

            output, error = self._invoke_tool(tool_fn, args)
            if error is not None:
                result = InterceptionResult(
                    status=InterceptionStatus.EXECUTION_ERROR,
                    executed=True,
                    tool_name=tool_name,
                    arguments=args,
                    decision=decision,
                    tool_output=None,
                    error=error,
                    human_approved=True,
                )
                self._history.append(result)
                return result

            self._record_context_update(execution_context, tool_name, args, output)
            result = InterceptionResult(
                status=InterceptionStatus.APPROVED_AND_EXECUTED,
                executed=True,
                tool_name=tool_name,
                arguments=args,
                decision=decision,
                tool_output=output,
                human_approved=True,
            )
            self._history.append(result)
            return result

        output, error = self._invoke_tool(tool_fn, args)
        if error is not None:
            result = InterceptionResult(
                status=InterceptionStatus.EXECUTION_ERROR,
                executed=True,
                tool_name=tool_name,
                arguments=args,
                decision=decision,
                tool_output=None,
                error=error,
                human_approved=None,
            )
            self._history.append(result)
            return result

        self._record_context_update(execution_context, tool_name, args, output)
        result = InterceptionResult(
            status=InterceptionStatus.EXECUTED,
            executed=True,
            tool_name=tool_name,
            arguments=args,
            decision=decision,
            tool_output=output,
            human_approved=None,
        )
        self._history.append(result)
        return result

    # Authorizes a proposed tool call and enforces the resulting decision before calling tool_fn.
    def intercept(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        tool_fn: Callable[..., Any] | None = None,
        execution_context: ExecutionContext | None = None,
    ) -> InterceptionResult:
        """Intercept a proposed tool call, authorize it, and execute only if permitted."""
        args = dict(arguments or {})
        decision = self.inspect_and_authorize(
            tool_name=tool_name,
            arguments=args,
            execution_context=execution_context,
        )
        return self.enforce_decision(
            decision=decision,
            tool_fn=tool_fn,
            execution_context=execution_context,
        )

    # Looks up a registered tool by name and runs intercept() on it.
    def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        execution_context: ExecutionContext | None = None,
    ) -> InterceptionResult:
        """Intercept and execute a previously registered tool by name."""
        tool_fn = self._registered_tools.get(tool_name)
        return self.intercept(
            tool_name=tool_name,
            arguments=arguments,
            tool_fn=tool_fn,
            execution_context=execution_context,
        )

    # Returns a guarded wrapper function that routes calls through intercept() before invoking tool_fn.
    def wrap_tool(
        self,
        tool_name: str,
        tool_fn: Callable[..., Any],
        execution_context: ExecutionContext | None = None,
    ) -> Callable[..., InterceptionResult]:
        """Return a guarded wrapper around a Python tool callable."""

        # Intercepts keyword arguments and executes tool_fn only if authorized.
        def guarded(**kwargs: Any) -> InterceptionResult:
            return self.intercept(
                tool_name=tool_name,
                arguments=kwargs,
                tool_fn=tool_fn,
                execution_context=execution_context,
            )

        guarded.__name__ = f"guarded_{tool_name}"
        return guarded

    # Returns a copy of all recorded InterceptionResult entries.
    def get_history(self) -> list[InterceptionResult]:
        return list(self._history)

    # Clears the recorded interception history list.
    def clear_history(self) -> None:
        self._history.clear()


# Convenience helper that creates a ToolInterceptor and intercepts a single tool call.
def intercept_tool_call(
    tool_name: str,
    arguments: dict[str, Any] | None,
    intent_profile: IntentProfile,
    tool_fn: Callable[..., Any] | None = None,
    execution_context: ExecutionContext | None = None,
    approval_callback: Callable[[AuthorizationDecision], bool] | None = None,
    raise_on_block: bool = False,
) -> InterceptionResult:
    """Convenience function to intercept a single proposed tool call."""
    interceptor = ToolInterceptor(
        intent_profile=intent_profile,
        approval_callback=approval_callback,
        raise_on_block=raise_on_block,
    )
    return interceptor.intercept(
        tool_name=tool_name,
        arguments=arguments,
        tool_fn=tool_fn,
        execution_context=execution_context,
    )
