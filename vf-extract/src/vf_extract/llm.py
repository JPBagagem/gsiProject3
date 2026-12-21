"""Call the model CLI that VF_EXTRACT_LLM_COMMAND names."""

import os
import shlex
import subprocess


class LLMNotConfigured(ValueError):
    """No model CLI is set."""


def llm_command(purpose: str) -> list[str]:
    """The command from VF_EXTRACT_LLM_COMMAND, with -m MODEL when VF_EXTRACT_LLM_MODEL is set."""
    command = shlex.split(os.environ.get("VF_EXTRACT_LLM_COMMAND", ""))
    model = os.environ.get("VF_EXTRACT_LLM_MODEL")
    if model:
        command = [*(command or ["llm"]), "-m", model]
    if not command:
        raise LLMNotConfigured(f"set VF_EXTRACT_LLM_COMMAND {purpose}")
    return command


def run_llm(prompt: str, command: list[str] | None = None) -> str:
    """Send the prompt on stdin and return what the model prints."""
    command = command or llm_command("to repair a Semgrep rule")
    return subprocess.run(
        command, input=prompt, text=True, stdout=subprocess.PIPE, check=True, timeout=120
    ).stdout
