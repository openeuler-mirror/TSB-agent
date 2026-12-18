"""Argument-safe command execution and controlled virtrust log capture."""

from __future__ import annotations

from contextlib import nullcontext
import os
from pathlib import Path
import pwd
import grp
import subprocess
import tempfile
import shutil
from typing import Mapping, Sequence


def artifact_dir(prefix: str | Path | None = None) -> Path:
    """Resolve the configured artifact prefix, repository build, or RPM install."""
    selected = prefix or os.environ.get("VIRTRUST_ARTIFACT_DIR")
    if selected:
        path = Path(selected).expanduser().resolve(strict=True)
        return path
    repo_default = Path(__file__).resolve().parents[3] / "virtrust" / "output" / "virtrust"
    if repo_default.exists():
        return repo_default.resolve(strict=True)
    rpm_prefix = Path("/usr")
    if (rpm_prefix / "bin" / "virtrust-sh").is_file():
        return rpm_prefix
    raise RuntimeError(
        "No Virtrust artifacts found. Set VIRTRUST_ARTIFACT_DIR or build "
        f"{repo_default}; /usr/bin/virtrust-sh was not found."
    )


def executable_path(name: str, prefix: str | Path | None = None) -> Path:
    root = artifact_dir(prefix)
    candidate = root / "bin" / name
    if not candidate.is_file() and root == Path("/usr"):
        candidate = root / "bin" / name
    if not candidate.is_file():
        raise FileNotFoundError(f"Virtrust executable not found: {candidate}")
    return candidate


def _minimal_env(prefix: Path, *, extra_env: Mapping[str, str] | None = None) -> tuple[dict[str, str], tempfile.TemporaryDirectory | None]:
    env = os.environ.copy()
    for key in ("LD_PRELOAD", "LD_AUDIT"):
        env.pop(key, None)
    temp_loader = None
    if prefix != Path("/usr"):
        library = next((p for p in (prefix / "lib64" / "libvirtrust-shared.so",
                                    prefix / "lib" / "libvirtrust-shared.so") if p.is_file()), None)
        if library:
            temp_loader = tempfile.TemporaryDirectory(prefix="virtrust-loader-")
            loader = Path(temp_loader.name)
            loader.chmod(0o755)
            for source_dir in (prefix / "lib64", prefix / "lib"):
                if not source_dir.is_dir():
                    continue
                for source in source_dir.glob("*.so*"):
                    if source.name.startswith("libinterfac.so") and os.environ.get(
                            "VIRTRUST_INCLUDE_LOCAL_INTERFAC") != "1":
                        continue
                    target = loader / source.name
                    if not target.exists():
                        shutil.copy2(source, target)
                        target.chmod(0o644)
            env["LD_LIBRARY_PATH"] = str(loader)
        else:
            env.pop("LD_LIBRARY_PATH", None)
    else:
        env.pop("LD_LIBRARY_PATH", None)
    if extra_env:
        env.update(extra_env)
    return env, temp_loader


def _user_preexec(info: pwd.struct_passwd):
    def drop_privileges() -> None:
        os.setgroups([entry.gr_gid for entry in grp.getgrall() if info.pw_name in entry.gr_mem] + [info.pw_gid])
        os.setgid(info.pw_gid)
        os.setuid(info.pw_uid)

    return drop_privileges


def run_binary(
    executable: str | Path,
    args: Sequence[str],
    *,
    prefix: str | Path | None = None,
    timeout: float = 10,
    log_dir: str | Path | None = None,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    user: str | None = None,
    log_filename: str = "virtrust.log",
) -> subprocess.CompletedProcess[str]:
    """Run an executable without a shell and attach its captured log to the result."""
    if isinstance(executable, str) and "/" not in executable:
        binary = executable_path(executable, prefix)
        root = artifact_dir(prefix)
    else:
        binary = Path(executable).expanduser().resolve(strict=True)
        root = artifact_dir(prefix) if prefix else binary.parent.parent
    work_context = (tempfile.TemporaryDirectory(prefix="virtrust-cli-")
                    if log_dir is None and cwd is None else nullcontext())
    with work_context as temporary_work:
        work_dir = Path(temporary_work or log_dir or cwd or ".").expanduser().resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
        account = pwd.getpwnam(user) if user and os.geteuid() == 0 else None
        preexec = _user_preexec(account) if account is not None else None
        if account is not None and temporary_work is None:
            work_dir.chmod(0o755)
        log_path = work_dir / log_filename
        try:
            log_path.unlink()
        except FileNotFoundError:
            pass
        child_env, temp_loader = _minimal_env(root, extra_env=env)
        try:
            if account is not None:
                public_binary = work_dir / f".virtrust-{binary.name}"
                shutil.copy2(binary, public_binary)
                public_binary.chmod(0o755)
                binary = public_binary
                if temporary_work is not None:
                    # Virtrust must be able to create its log after the child drops privileges.
                    os.chown(work_dir, account.pw_uid, account.pw_gid)
            result = subprocess.run(
                [str(binary), *map(str, args)], cwd=work_dir, env=child_env,
                capture_output=True, text=True, timeout=timeout, check=False,
                preexec_fn=preexec,
            )
            result.log_path = log_path
            try:
                result.virtrust_log = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                result.virtrust_log = ""
            return result
        finally:
            if temp_loader is not None:
                temp_loader.cleanup()


def run_as_user(
    command: Sequence[str],
    *,
    user: str,
    timeout: float = 20,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run an arbitrary argument vector as a named account when running as root."""
    current = pwd.getpwuid(os.geteuid()).pw_name
    preexec = _user_preexec(pwd.getpwnam(user)) if os.geteuid() == 0 else None
    if current != user and preexec is None:
        raise PermissionError(f"Cannot switch from {current} to non-root user {user}; run this test as root")
    return subprocess.run(list(command), cwd=cwd, env=dict(env) if env else None,
                          capture_output=True, text=True, timeout=timeout,
                          check=False, preexec_fn=preexec)


def captured_text(result: subprocess.CompletedProcess[str]) -> str:
    return f"{result.stdout or ''}{result.stderr or ''}{getattr(result, 'virtrust_log', '')}"
