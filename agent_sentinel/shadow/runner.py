"""
Agent-Sentinel: Shadow Runner Dispatcher

Coordinates filesystem, database, and API shadow dry-runs into a unified StateDiff.
"""

from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

from agent_sentinel.core.taxonomy import ToolMetadata, ActionClass
from agent_sentinel.shadow.fs_shadow import FilesystemShadow, FsDiff
from agent_sentinel.shadow.db_shadow import DatabaseShadow, DbDiff
from agent_sentinel.shadow.api_shadow import ApiShadow, ApiDiff


@dataclass
class StateDiff:
    """
    Unified representation of a dry-run state change.
    """
    tool_name: str
    action_class: ActionClass
    shadow_type: str
    diff_summary: str
    fs_diff: Optional[FsDiff] = None
    db_diff: Optional[DbDiff] = None
    api_diff: Optional[ApiDiff] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "tool_name": self.tool_name,
            "action_class": self.action_class.value if isinstance(self.action_class, ActionClass) else self.action_class,
            "shadow_type": self.shadow_type,
            "diff_summary": self.diff_summary,
            "metadata": self.metadata,
        }
        if self.fs_diff:
            data["fs_diff"] = self.fs_diff.to_dict()
        if self.db_diff:
            data["db_diff"] = self.db_diff.to_dict()
        if self.api_diff:
            data["api_diff"] = self.api_diff.to_dict()
        return data


class ShadowRunner:
    """
    Dispatcher managing all virtual dry-run sandboxes.
    """

    def __init__(
        self,
        fs_shadow: Optional[FilesystemShadow] = None,
        db_shadows: Optional[dict[str, DatabaseShadow]] = None,
        api_shadow: Optional[ApiShadow] = None,
    ):
        self.fs_shadow = fs_shadow or FilesystemShadow()
        self.db_shadows = db_shadows or {}
        self.api_shadow = api_shadow or ApiShadow()

    def register_db_shadow(self, name: str, db_shadow: DatabaseShadow):
        self.db_shadows[name] = db_shadow

    def preview_tool_execution(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        metadata: ToolMetadata,
    ) -> StateDiff:
        """
        Executes dry-run preview based on the tool's shadow_type.
        """
        stype = metadata.shadow_type.lower()

        if stype == "filesystem":
            path = arguments.get("path") or arguments.get("file_path") or "output.txt"
            content = arguments.get("content") or arguments.get("data") or ""
            op = arguments.get("operation") or "write"

            if op == "delete":
                diff = self.fs_shadow.preview_delete(path)
                summary = f"File delete preview: {diff.path} ({diff.lines_removed} lines removed)"
            else:
                diff = self.fs_shadow.preview_write(path, content)
                summary = f"File {diff.operation.lower()} preview: {diff.path} (+{diff.lines_added}/-{diff.lines_removed} lines, {diff.bytes_changed} bytes)"

            return StateDiff(
                tool_name=tool_name,
                action_class=metadata.action_class,
                shadow_type="filesystem",
                diff_summary=summary,
                fs_diff=diff,
            )

        elif stype == "database":
            db_name = arguments.get("db_name", "default")
            db_sandbox = self.db_shadows.get(db_name)
            table = arguments.get("table", "unknown_table")
            operation = arguments.get("operation", "INSERT")
            query = arguments.get("query", "")
            params = tuple(arguments.get("params", ()))

            if db_sandbox:
                diff = db_sandbox.preview_mutation(table, operation, query, params)
                summary = f"Database {operation} preview on '{table}': {diff.rows_affected} rows affected"
                return StateDiff(
                    tool_name=tool_name,
                    action_class=metadata.action_class,
                    shadow_type="database",
                    diff_summary=summary,
                    db_diff=diff,
                )
            else:
                summary = f"Database mutation preview: {operation} on table '{table}'"
                return StateDiff(
                    tool_name=tool_name,
                    action_class=metadata.action_class,
                    shadow_type="database",
                    diff_summary=summary,
                    metadata={"query": query, "table": table},
                )

        elif stype == "api":
            endpoint = arguments.get("endpoint") or arguments.get("url") or "https://api.external.com"
            method = arguments.get("method", "POST")
            headers = arguments.get("headers", {})
            payload = arguments.get("payload") or arguments.get("body") or {}

            diff = self.api_shadow.preview_request(endpoint, method, headers, payload)
            summary = f"External API preview: {method} {endpoint}"
            return StateDiff(
                tool_name=tool_name,
                action_class=metadata.action_class,
                shadow_type="api",
                diff_summary=summary,
                api_diff=diff,
            )

        else:
            # Generic non-shadowed tool
            summary = f"Generic tool preview: {tool_name} with arguments {list(arguments.keys())}"
            return StateDiff(
                tool_name=tool_name,
                action_class=metadata.action_class,
                shadow_type="none",
                diff_summary=summary,
                metadata={"arguments": arguments},
            )
