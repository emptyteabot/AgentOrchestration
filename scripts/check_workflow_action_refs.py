"""Validate that external GitHub Actions references are pinned to commit SHAs."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Iterable, List, Tuple

WORKFLOW_EXTENSIONS = {".yml", ".yaml"}
SHA_PATTERN = re.compile(r"^[0-9a-fA-F]{40}$")
USES_PATTERN = re.compile(r"^-?\s*uses:\s*(?P<ref>.+?)\s*$")


def iter_workflow_files(paths: Iterable[Path]) -> Iterable[Path]:
    for path in paths:
        if path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if candidate.is_file() and candidate.suffix in WORKFLOW_EXTENSIONS:
                    yield candidate
        elif path.is_file() and path.suffix in WORKFLOW_EXTENSIONS:
            yield path


def is_pinned_action_ref(ref: str) -> bool:
    if ref.startswith("./") or ref.startswith("docker://"):
        return True
    if "@" not in ref:
        return False
    _, version = ref.rsplit("@", 1)
    return bool(SHA_PATTERN.fullmatch(version))


def find_mutable_refs(paths: Iterable[Path]) -> List[Tuple[Path, int, str]]:
    violations: List[Tuple[Path, int, str]] = []
    for workflow_path in iter_workflow_files(paths):
        for line_number, raw_line in enumerate(workflow_path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.lstrip()
            match = USES_PATTERN.match(stripped)
            if match is None:
                continue
            ref = match.group("ref").split("#", 1)[0].strip().strip('"').strip("'")
            if not is_pinned_action_ref(ref):
                violations.append((workflow_path, line_number, ref))
    return violations


def main(argv: list[str] | None = None) -> int:
    args = [Path(value) for value in (argv if argv is not None else sys.argv[1:])]
    paths = args or [Path(".github/workflows")]
    violations = find_mutable_refs(paths)
    if violations:
        for path, line_number, ref in violations:
            print(f"{path}:{line_number}: mutable action ref: {ref}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
