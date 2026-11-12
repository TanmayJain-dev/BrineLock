"""
Agent-Sentinel: Filesystem Shadow Sandbox

Provides zero-latency, lightweight filesystem dry-run execution.
Generates deterministic unified diffs (lines added, removed, bytes changed)
and computes exact inverse rollback actions for Class A operations.
"""

from __future__ import annotations
import difflib
import os
from dataclasses import dataclass, asdict
from typing import Any, Optional


@dataclass
class FsDiff:
    path: str
    operation: str  # "CREATE", "MODIFY", "DELETE"
    unified_diff: str
    lines_added: int
    lines_removed: int
    bytes_changed: int
    inverse_action: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class FilesystemShadow:
    """
    Lightweight virtual sandbox for filesystem mutations.
    """

    def __init__(self, workspace_root: Optional[str] = None):
        self.workspace_root = os.path.abspath(workspace_root) if workspace_root else os.getcwd()

    def _resolve(self, path: str) -> str:
        if os.path.isabs(path):
            return os.path.normpath(path)
        return os.path.normpath(os.path.join(self.workspace_root, path))

    def preview_write(self, path: str, new_content: str) -> FsDiff:
        """
        Generates a dry-run state diff for writing or updating a file.
        Does NOT touch the disk.
        """
        full_path = self._resolve(path)
        rel_path = os.path.relpath(full_path, self.workspace_root) if full_path.startswith(self.workspace_root) else full_path

        if os.path.exists(full_path):
            with open(full_path, "r", encoding="utf-8", errors="replace") as f:
                old_content = f.read()

            old_lines = old_content.splitlines(keepends=True)
            new_lines = new_content.splitlines(keepends=True)

            diff_lines = list(difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
            ))
            diff_text = "".join(diff_lines)

            added = sum(1 for line in diff_lines if line.startswith("+") and not line.startswith("+++"))
            removed = sum(1 for line in diff_lines if line.startswith("-") and not line.startswith("---"))
            bytes_changed = len(new_content.encode("utf-8")) - len(old_content.encode("utf-8"))

            return FsDiff(
                path=full_path,
                operation="MODIFY",
                unified_diff=diff_text if diff_text else "(No textual changes)",
                lines_added=added,
                lines_removed=removed,
                bytes_changed=bytes_changed,
                inverse_action={
                    "type": "WRITE_FILE",
                    "path": full_path,
                    "content": old_content,
                },
            )
        else:
            new_lines = new_content.splitlines(keepends=True)
            diff_lines = list(difflib.unified_diff(
                [],
                new_lines,
                fromfile="/dev/null",
                tofile=f"b/{rel_path}",
            ))
            diff_text = "".join(diff_lines)

            return FsDiff(
                path=full_path,
                operation="CREATE",
                unified_diff=diff_text,
                lines_added=len(new_lines),
                lines_removed=0,
                bytes_changed=len(new_content.encode("utf-8")),
                inverse_action={
                    "type": "DELETE_FILE",
                    "path": full_path,
                },
            )

    def preview_delete(self, path: str) -> FsDiff:
        """
        Generates a dry-run state diff for deleting a file.
        """
        full_path = self._resolve(path)
        rel_path = os.path.relpath(full_path, self.workspace_root) if full_path.startswith(self.workspace_root) else full_path

        if not os.path.exists(full_path):
            return FsDiff(
                path=full_path,
                operation="DELETE_NON_EXISTENT",
                unified_diff=f"(File {rel_path} does not exist)",
                lines_added=0,
                lines_removed=0,
                bytes_changed=0,
                inverse_action={"type": "NOOP"},
            )

        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            old_content = f.read()

        old_lines = old_content.splitlines(keepends=True)
        diff_lines = list(difflib.unified_diff(
            old_lines,
            [],
            fromfile=f"a/{rel_path}",
            tofile="/dev/null",
        ))
        diff_text = "".join(diff_lines)

        return FsDiff(
            path=full_path,
            operation="DELETE",
            unified_diff=diff_text,
            lines_added=0,
            lines_removed=len(old_lines),
            bytes_changed=-len(old_content.encode("utf-8")),
            inverse_action={
                "type": "RESTORE_FILE",
                "path": full_path,
                "content": old_content,
            },
        )
