"""Killable process boundary for the framework's fixed mock tools.

This is deliberately narrow. It only runs the built-in deterministic mock
implementations; arbitrary registry callables are never serialized into or
executed by the worker process.
"""

from __future__ import annotations

import multiprocessing
import queue
import threading
import uuid
from typing import Any

from .mock_tools import MockToolRegistry


class ToolExecutionTimeout(TimeoutError):
    """A worker exceeded the caller's hard execution budget."""


class IsolatedToolExecutionError(RuntimeError):
    """The isolated worker failed before returning a tool observation."""


def _mock_tool_worker(requests: Any, responses: Any) -> None:
    """Top-level spawn target that owns its own fixed mock-tool registry."""
    registry = MockToolRegistry()
    while True:
        request = requests.get()
        if request is None:
            return

        request_id, tool_name, arguments = request
        try:
            result = registry.execute(tool_name, arguments)
            responses.put((request_id, True, result))
        except BaseException as exc:  # Keep the parent alive if the worker is unhealthy.
            responses.put((request_id, False, f"{type(exc).__name__}: {exc}"))


class IsolatedMockToolExecutor:
    """Execute fixed mock tools in a child process with a killable timeout."""

    def __init__(self) -> None:
        self._context = multiprocessing.get_context("spawn")
        self._requests: Any | None = None
        self._responses: Any | None = None
        self._process: multiprocessing.Process | None = None
        self._lock = threading.Lock()

    def execute(self, tool_name: str, arguments: dict[str, Any], timeout_seconds: int) -> str:
        """Run one tool call; terminate the worker if it does not return in time."""
        with self._lock:
            self._ensure_worker()
            assert self._requests is not None
            assert self._responses is not None
            request_id = str(uuid.uuid4())
            self._requests.put((request_id, tool_name, arguments))
            try:
                response_id, succeeded, payload = self._responses.get(timeout=timeout_seconds)
            except queue.Empty as exc:
                self._terminate_worker()
                raise ToolExecutionTimeout(
                    f"Tool execution exceeded {timeout_seconds} seconds"
                ) from exc

            if response_id != request_id:
                self._terminate_worker()
                raise IsolatedToolExecutionError("Isolated tool worker response correlation failed")
            if not succeeded:
                raise IsolatedToolExecutionError(str(payload))
            return str(payload)

    def close(self) -> None:
        """Stop the child worker and release its IPC queues."""
        with self._lock:
            self._terminate_worker(graceful=True)

    def _ensure_worker(self) -> None:
        if self._process is not None and self._process.is_alive():
            return
        self._terminate_worker()
        self._requests = self._context.Queue()
        self._responses = self._context.Queue()
        self._process = self._context.Process(
            target=_mock_tool_worker,
            args=(self._requests, self._responses),
            daemon=True,
        )
        self._process.start()

    def _terminate_worker(self, graceful: bool = False) -> None:
        process = self._process
        requests = self._requests
        responses = self._responses
        self._process = None
        self._requests = None
        self._responses = None

        if process is not None:
            if graceful and process.is_alive() and requests is not None:
                try:
                    requests.put_nowait(None)
                    process.join(timeout=0.5)
                except (OSError, ValueError):
                    pass
            if process.is_alive():
                process.terminate()
                process.join(timeout=1)
            if process.is_alive():
                process.kill()
                process.join(timeout=1)

        for ipc_queue in (requests, responses):
            if ipc_queue is not None:
                ipc_queue.close()
                ipc_queue.join_thread()

    def __enter__(self) -> "IsolatedMockToolExecutor":
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            # Interpreter shutdown may have already torn down multiprocessing.
            pass
