"""Tests for the deterministic AST slicer."""

import textwrap
from pathlib import Path

from stackalign.slicer import CodeSlice, DeterministicSlicer


def test_slice_python_file(tmp_path: Path):
    # Create a temporary "repo" with a single Python file
    src = tmp_path / "mod.py"
    src.write_text(
        textwrap.dedent(
            """\
            def foo(x):
                return x + 1

            class Bar:
                def method(self):
                    pass
            """
        ),
        encoding="utf-8",
    )

    slicer = DeterministicSlicer(tmp_path)
    slices = slicer.slice_python_file(src)

    assert len(slices) >= 2
    names = {s.slice_id for s in slices}
    assert any("foo" in n for n in names)
    assert any("Bar.method" in n for n in names)

    for s in slices:
        assert isinstance(s, CodeSlice)
        assert s.line_start >= 1
        assert s.line_end >= s.line_start
        assert len(s.sha256) == 64
        assert s.source
