#!/usr/bin/env python
"""Manual import and artifact check for the optional debug UI."""

from __future__ import annotations

from pathlib import Path
import sys


sys.path.append(str(Path.cwd()))


def main() -> int:
    try:
        import pandas  # noqa: F401
        import plotly  # noqa: F401
        import streamlit  # noqa: F401
        from debug_ui.app import main as ui_main  # noqa: F401
        from debug_ui.components.charts import render_goal_drift_chart  # noqa: F401
        from debug_ui.components.state_card import render_agent_state  # noqa: F401
        from debug_ui.loaders import TraceLoader, discover_traces
        from debug_ui.views.causal import render_causal_view  # noqa: F401
        from debug_ui.views.cognitive import render_cognitive_view  # noqa: F401
        from debug_ui.views.timeline import render_timeline_view  # noqa: F401
    except ImportError as exc:
        print(f"UI dependency or module import failed: {exc}", file=sys.stderr)
        return 1

    traces = discover_traces("traces")
    if not traces:
        print("No trace artifacts found in traces/", file=sys.stderr)
        return 1

    try:
        loader = TraceLoader(str(traces[0]))
        loader.load()
    except (OSError, ValueError) as exc:
        print(f"Trace validation failed: {exc}", file=sys.stderr)
        return 1

    print(
        "UI backend verified: "
        f"{len(traces)} trace artifact(s), {len(loader.get_events())} event(s), "
        f"{len(loader.get_violations())} violation(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
