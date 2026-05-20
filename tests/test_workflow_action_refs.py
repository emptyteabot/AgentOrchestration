import subprocess
import sys
from pathlib import Path
from textwrap import dedent

SCRIPT = Path("scripts/check_workflow_action_refs.py")


def run_checker(*paths):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *[str(path) for path in paths]],
        capture_output=True,
        text=True,
        check=False,
    )


def test_checker_accepts_pinned_current_workflow():
    result = run_checker(Path(".github/workflows"))
    assert result.returncode == 0, result.stderr


def test_checker_rejects_mutable_action_tags(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        dedent(
            """
            name: CI
            on: [push]
            jobs:
              test:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - uses: ./local-action
                  - uses: docker://alpine:3.20
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )

    result = run_checker(workflow.parent)
    assert result.returncode == 1
    assert "actions/checkout@v4" in result.stderr
