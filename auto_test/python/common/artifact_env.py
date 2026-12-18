from pathlib import Path

from .command_runner import artifact_dir, run_binary


def default_artifact_dir() -> Path:
    """Return the artifact prefix from the environment, repository, or RPM install."""
    return artifact_dir()


def run_virtrust_cli(args, *, timeout=10, prefix=None):
    """Run virtrust-sh in an isolated cwd and attach the resulting log to its result.

    The historical signature and ``CompletedProcess`` return shape are preserved.
    The result additionally exposes ``virtrust_log`` and ``log_path`` attributes.
    """
    selected = Path(prefix).resolve(strict=True) if prefix else default_artifact_dir()
    return run_binary("virtrust-sh", args, timeout=timeout, prefix=selected)
