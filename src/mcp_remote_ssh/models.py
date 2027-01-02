"""Pydantic models for structured tool outputs.

Tools annotated with these return types get a declared outputSchema and
validated structuredContent in the MCP protocol -- clients no longer have
to guess the shape of a result from docstring examples.
"""

from __future__ import annotations

from pydantic import BaseModel


class ExecResult(BaseModel):
    """Result of ssh_execute."""

    stdout: str
    stderr: str
    exit_code: int
