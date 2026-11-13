"""
Agent-Sentinel: User-Space Copy-on-Write (CoW) Filesystem Sandbox

Provides lightweight, unprivileged Copy-on-Write filesystem virtualization.
Reads fall through to the real workspace (lowerdir); mutations are isolated in upperdir.
Enables multi-file diff generation and instant O(1) rollback by discarding the upperdir.
"""

from __future__ import annotations
import difflib
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CowFileDelta:
    relative_path: str
    action: str  # "CREATED", "MODIFIED", "DELETED"
    unified_diff: str
    bytes_delta: int


@dataclass
class CowDiffSummary:
    deltas: list[CowFileDelta]
    total_added_lines: int
    total_removed_lines: int
    files_created: int
    files_modified: int
    files_deleted: int

    @property
    def has_changes(self) -> bool:
        return len(self.deltas) > 0


class WorkspaceTraversalError(PermissionError, ValueError):
    """Raised when an operation attempts directory traversal outside the shadow workspace."""
    pass


class CowFilesystem:
    """
    User-space Copy-on-Write filesystem sandbox.
    """

    def __init__(self, lower_dir: str, upper_dir: Optional[str] = None):
        self.lower_dir = os.path.abspath(lower_dir)
        self.upper_dir = os.path.abspath(upper_dir) if upper_dir else tempfile.mkdtemp(prefix="sentinel_cow_")
        self._whiteouts: set[str] = set()  # set of relative paths marked as deleted

    def _rel(self, path: str) -> str:
        lower_real = os.path.realpath(self.lower_dir)
        if os.path.isabs(path):
            target_real = os.path.realpath(path)
            try:
                common = os.path.commonpath([lower_real, target_real])
            except ValueError:
                common = ""
            if common == lower_real:
                return os.path.relpath(target_real, lower_real)
            raise WorkspaceTraversalError(f"Access denied: path outside workspace: {path}")
        norm = os.path.normpath(path)
        if norm == ".." or norm.startswith("../") or norm.startswith(".." + os.sep) or os.path.isabs(norm):
            raise WorkspaceTraversalError(f"Path traversal outside shadow workspace is forbidden: {path}")
        return norm

    def read_file(self, path: str) -> str:
        rel = self._rel(path)
        if rel in self._whiteouts:
            raise FileNotFoundError(f"File '{rel}' was deleted in shadow session")

        upper_path = os.path.join(self.upper_dir, rel)
        if os.path.exists(upper_path):
            with open(upper_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()

        lower_path = os.path.join(self.lower_dir, rel)
        if os.path.exists(lower_path):
            with open(lower_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()

        raise FileNotFoundError(f"File '{rel}' not found in shadow workspace")

    def write_file(self, path: str, content: str):
        rel = self._rel(path)
        if rel in self._whiteouts:
            self._whiteouts.remove(rel)

        upper_path = os.path.join(self.upper_dir, rel)
        os.makedirs(os.path.dirname(upper_path), exist_ok=True)
        with open(upper_path, "w", encoding="utf-8") as f:
            f.write(content)

    def delete_file(self, path: str):
        rel = self._rel(path)
        self._whiteouts.add(rel)
        upper_path = os.path.join(self.upper_dir, rel)
        if os.path.exists(upper_path):
            os.remove(upper_path)

    def generate_diff(self) -> CowDiffSummary:
        deltas = []
        tot_add = 0
        tot_rem = 0
        n_created = 0
        n_mod = 0
        n_del = 0

        # Scan upperdir for created and modified files
        for root, _, files in os.walk(self.upper_dir):
            for file in files:
                upper_file = os.path.join(root, file)
                rel = os.path.relpath(upper_file, self.upper_dir)
                lower_file = os.path.join(self.lower_dir, rel)

                with open(upper_file, "r", encoding="utf-8", errors="replace") as f:
                    new_text = f.read()
                new_lines = new_text.splitlines(keepends=True)

                if os.path.exists(lower_file):
                    with open(lower_file, "r", encoding="utf-8", errors="replace") as f:
                        old_text = f.read()
                    old_lines = old_text.splitlines(keepends=True)

                    diff_lines = list(difflib.unified_diff(
                        old_lines, new_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}"
                    ))
                    diff_text = "".join(diff_lines)
                    add = sum(1 for line in diff_lines if line.startswith("+") and not line.startswith("+++"))
                    rem = sum(1 for line in diff_lines if line.startswith("-") and not line.startswith("---"))
                    tot_add += add
                    tot_rem += rem
                    n_mod += 1

                    deltas.append(CowFileDelta(
                        relative_path=rel,
                        action="MODIFIED",
                        unified_diff=diff_text,
                        bytes_delta=len(new_text.encode()) - len(old_text.encode()),
                    ))
                else:
                    diff_lines = list(difflib.unified_diff(
                        [], new_lines, fromfile="/dev/null", tofile=f"b/{rel}"
                    ))
                    diff_text = "".join(diff_lines)
                    tot_add += len(new_lines)
                    n_created += 1

                    deltas.append(CowFileDelta(
                        relative_path=rel,
                        action="CREATED",
                        unified_diff=diff_text,
                        bytes_delta=len(new_text.encode()),
                    ))

        # Check whiteout deletions
        for rel in self._whiteouts:
            lower_file = os.path.join(self.lower_dir, rel)
            if os.path.exists(lower_file):
                with open(lower_file, "r", encoding="utf-8", errors="replace") as f:
                    old_text = f.read()
                old_lines = old_text.splitlines(keepends=True)
                diff_text = "".join(difflib.unified_diff(old_lines, [], fromfile=f"a/{rel}", tofile="/dev/null"))
                tot_rem += len(old_lines)
                n_del += 1

                deltas.append(CowFileDelta(
                    relative_path=rel,
                    action="DELETED",
                    unified_diff=diff_text,
                    bytes_delta=-len(old_text.encode()),
                ))

        return CowDiffSummary(
            deltas=deltas,
            total_added_lines=tot_add,
            total_removed_lines=tot_rem,
            files_created=n_created,
            files_modified=n_mod,
            files_deleted=n_del,
        )

    def commit(self):
        """Merges upperdir changes into lowerdir."""
        for root, _, files in os.walk(self.upper_dir):
            for file in files:
                src = os.path.join(root, file)
                rel = os.path.relpath(src, self.upper_dir)
                dst = os.path.join(self.lower_dir, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)

        for rel in self._whiteouts:
            target = os.path.join(self.lower_dir, rel)
            if os.path.exists(target):
                os.remove(target)

        self.reset()

    def reset(self):
        """Discards all upperdir mutations and whiteouts instantly."""
        shutil.rmtree(self.upper_dir, ignore_errors=True)
        os.makedirs(self.upper_dir, exist_ok=True)
        self._whiteouts.clear()
