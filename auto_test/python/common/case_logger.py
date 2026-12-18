"""Structured step, test-data, command, and assertion logging for Python test cases."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("virtrust.test")
_ACTIVE_RECORDER: CaseRecorder | None = None


def format_preview(value: Any, *, max_len: int = 120, quote_str: bool = True) -> str:
    """Format values concisely for single-line INFO logs while keeping length visibility."""
    if isinstance(value, Path):
        text = str(value)
    elif isinstance(value, str):
        collapsed = value.replace("\r\n", "\n").replace("\n", "\\n")
        if len(collapsed) <= max_len:
            return repr(collapsed) if quote_str else collapsed
        head = max(max_len // 2, 16)
        tail = max(max_len - head - 3, 12)
        preview = f"{collapsed[:head]}...{collapsed[-tail:]}"
        return f"{preview!r} (len={len(value)})" if quote_str else f"{preview} (len={len(value)})"
    else:
        text = repr(value)
    if len(text) <= max_len:
        return text
    return f"{text[:max_len - 3]}... (len={len(text)})"


def format_fields(**fields: Any) -> str:
    """Render keyword pairs as a compact, readable key=value list."""
    return ", ".join(f"{key}={format_preview(value)}" for key, value in fields.items())


def _format_detail_value(value: Any) -> str:
    if isinstance(value, str):
        return value
    return repr(value)


class CaseRecorder:
    """Per-case structured logger for test steps, test data, commands, and assertions."""

    def __init__(self, case_id: str, *, logger: logging.Logger | None = None, activate: bool = True):
        self.case_id = case_id
        self.logger = logger or LOGGER
        self.step_no = 0
        self.current_step = ""
        if activate:
            set_active_recorder(self)

    def _emit(self, level: int, tag: str, message: str, **fields: Any) -> None:
        suffix = f" | {format_fields(**fields)}" if fields else ""
        self.logger.log(level, "[%s] [%s] %s%s", self.case_id, tag, message, suffix)

    def data(self, title: str, **fields: Any) -> None:
        """Record the inputs, fixtures, or observed data used in the current test."""
        self._emit(logging.INFO, "数据", title, **fields)

    def step(self, title: str, **fields: Any) -> int:
        """Record the start of a numbered test step."""
        self.step_no += 1
        self.current_step = f"步骤 {self.step_no}: {title}"
        self._emit(logging.INFO, f"步骤 {self.step_no}", title, **fields)
        return self.step_no

    def command(self, command_text: str, *, returncode: int | None = None, **fields: Any) -> None:
        """Record an executed command and its exit status."""
        payload = dict(fields)
        if returncode is not None:
            payload["returncode"] = returncode
        self._emit(logging.INFO, "命令", command_text, **payload)

    def info(self, message: str, **fields: Any) -> None:
        """Record supplementary runtime context."""
        self._emit(logging.INFO, "信息", message, **fields)

    def check(
        self,
        condition: bool,
        *,
        what: str,
        expected: Any,
        actual: Any,
        detail: str = "",
    ) -> None:
        """Assert a condition with explicit Chinese description, expected value, and actual value."""
        expected_preview = format_preview(expected, max_len=140, quote_str=False)
        actual_preview = format_preview(actual, max_len=160, quote_str=False)
        if condition:
            self.logger.info(
                "[%s] [断言通过] %s | 预期: %s | 实际: %s",
                self.case_id,
                what,
                expected_preview,
                actual_preview,
            )
            return

        step_prefix = f"[{self.current_step}] " if self.current_step else ""
        lines = [
            f"[{self.case_id}] {step_prefix}断言失败：{what}",
            f"  预期: {_format_detail_value(expected)}",
            f"  实际: {_format_detail_value(actual)}",
        ]
        if detail:
            lines.append(f"  详情:\n{detail}")
        failure_message = "\n".join(lines)
        self.logger.error("%s", failure_message)
        raise AssertionError(failure_message)


def active_recorder() -> CaseRecorder | None:
    return _ACTIVE_RECORDER


def set_active_recorder(recorder: CaseRecorder | None) -> None:
    global _ACTIVE_RECORDER
    _ACTIVE_RECORDER = recorder


def reset_active_recorder() -> None:
    set_active_recorder(None)


def get_recorder(default_case_id: str = "公共检查") -> CaseRecorder:
    if _ACTIVE_RECORDER is not None:
        return _ACTIVE_RECORDER
    return CaseRecorder(default_case_id, activate=False)
