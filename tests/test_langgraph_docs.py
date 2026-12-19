"""Execute the LangGraph guide's Python examples in a fresh process."""
import os
from pathlib import Path
import re

import pytest

from test_plugin_docs import run, script_command

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs/integrations/langgraph.md"


def test_langgraph_guide_examples(tmp_path):
    pytest.importorskip("langgraph")
    fences = re.findall(r"(?:<!-- example: ([\w/.-]+) -->\n)?```python\n(.*?)\n```", GUIDE.read_text(), re.S)
    assert fences, "the guide must contain Python examples"
    env = dict(os.environ, PYTHONPATH=str(ROOT), LITELLM_LOCAL_MODEL_COST_MAP="True")
    for filename, source in fences:
        assert filename, "executable examples need a filename"
        path = tmp_path / filename
        assert path.resolve().is_relative_to(tmp_path.resolve())
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source + "\n")
        run(script_command(path), tmp_path, env)
