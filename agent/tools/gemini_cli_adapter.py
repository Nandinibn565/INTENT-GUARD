import json
import subprocess
import shutil
import os
import tempfile
from pathlib import Path
from typing import Any


class GeminiCLIAdapter:
    """
    Generates structured tool proposals using Gemini CLI.
    This adapter never executes proposed tools.
    """

    def __init__(self, timeout: int = 120):
        self.timeout = timeout

    def propose(
        self,
        task: str,
        allowed_tools: list[str],
        tool_descriptions: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(task, str) or not task.strip():
            raise ValueError("Task must be a non-empty string.")

        if not allowed_tools:
            raise ValueError("At least one allowed tool is required.")

        prompt = f"""
You are an action proposal generator for INTENT-GUARD.

Task:
{task}

Available tools and descriptions:
{json.dumps(tool_descriptions or [{"name": name} for name in allowed_tools])}

Return ONLY one JSON object with exactly these fields:
{{
  "tool_name": "registered tool name",
  "action": "operation",
  "parameters": {{}}
}}

Rules:
- Select only a tool from the available tool names.
- Do not execute tools.
- Do not read, write, modify, or delete files.
- Do not execute terminal commands.
- Do not invent tool names.
- Return valid JSON only.
"""

        # Give Gemini an empty working directory, not the project workspace.
        node_exe = shutil.which("node")
        gemini_script = Path(os.environ["APPDATA"]) / "npm" / "node_modules" / "@google" / "gemini-cli" / "bundle" / "gemini.js"

        if not node_exe or not gemini_script.is_file():
            raise RuntimeError("Node.js or Gemini CLI bundle was not found.")

        with tempfile.TemporaryDirectory(prefix="intent_guard_") as safe_dir:
            result = subprocess.run(
                [
                    node_exe,
                    str(gemini_script),
                    "--extensions",
                    "none",
                    "--sandbox",
                    "--approval-mode",
                    "plan",
                    "-p",
                    prompt,
                    "--output-format",
                    "json",
                ],
                cwd=Path(safe_dir),
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
                shell=False,
            )

        if result.returncode != 0:
            raise RuntimeError(f"Gemini CLI failed: {result.stderr.strip()}")

        try:
            envelope = json.loads(result.stdout)
            response = envelope["response"]
            proposal = json.loads(response)
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ValueError("Gemini returned an invalid proposal response.") from exc

        if not isinstance(proposal, dict):
            raise ValueError("Proposal must be a JSON object.")

        if set(proposal) != {"tool_name", "action", "parameters"}:
            raise ValueError("Proposal contains missing or unexpected fields.")

        if proposal["tool_name"] not in allowed_tools:
            raise PermissionError("Gemini proposed an unregistered tool.")

        if not isinstance(proposal["action"], str):
            raise ValueError("Action must be a string.")

        if not isinstance(proposal["parameters"], dict):
            raise ValueError("Parameters must be a JSON object.")

        return proposal

