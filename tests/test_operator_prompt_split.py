"""Tests for the operator-prompt split (the kernel + phase modules).

The split is the free-model design: a 9 KB kernel carries the
non-negotiables; the agent reads phase modules from disk.  The tests prove
the split's discipline — the thing that makes it safe:

  * every non-empty line of the original survives in an output (no rule
    silently dropped — the fabricated-citation failure class);
  * §1 and §2 are VERBATIM in the kernel (the safety story is never
    paraphrased);
  * the kernel is materially smaller than the original (the whole point);
  * the route serves the kernel by kind.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import pytest

import split_operator_prompt as splitter


class TestSplit:

    def test_the_split_verifies_no_line_is_lost(self):
        """The split's own verification: every non-empty line of the
        original appears in at least one output file."""
        result = splitter.build()
        assert result["missing_lines"] == [], (
            "%d line(s) lost: %s" % (len(result["missing_lines"]),
                                     result["missing_lines"][:3]))

    def test_the_safety_sections_are_verbatim_in_the_kernel(self):
        result = splitter.build()
        kernel = (splitter.OUT_DIR / "kernel.md").read_text(encoding="utf-8")
        for rule in splitter.SAFETY_RULES:
            start = splitter.PROMPT.read_text(encoding="utf-8").find(rule)
            if start < 0:
                continue
            line = (splitter.PROMPT.read_text(encoding="utf-8")
                    [start:splitter.PROMPT.read_text(encoding="utf-8")
                     .find("\n", start)].strip())
            assert line in kernel, "safety rule not verbatim: " + rule

    def test_the_kernel_is_materially_smaller(self):
        result = splitter.build()
        assert result["kernel_bytes"] < result["original_bytes"] / 3, (
            "the kernel must be at least a third of the original for the "
            "free-model design to mean anything")

    def test_the_kernel_carries_the_phase_router(self):
        splitter.build()
        kernel = (splitter.OUT_DIR / "kernel.md").read_text(encoding="utf-8")
        assert "PHASE ROUTER" in kernel
        assert "module-queue.md" in kernel
        assert "module-differential.md" in kernel

    def test_every_module_the_router_names_exists(self):
        splitter.build()
        kernel = (splitter.OUT_DIR / "kernel.md").read_text(encoding="utf-8")
        import re
        named = set(re.findall(r"`(prompts/module-[a-z-]+\.md)`", kernel))
        missing = [n for n in named
                   if not (splitter.OUT_DIR / n.split("/")[-1]).exists()]
        assert not missing, "the router names modules that do not exist: %s" % missing

    def test_the_rotation_journal_discipline_is_in_the_kernel(self):
        splitter.build()
        kernel = (splitter.OUT_DIR / "kernel.md").read_text(encoding="utf-8")
        assert "rotation-journal" in kernel


class TestKernelRoute:

    def test_the_prompt_route_serves_the_kernel(self, api, bridge):
        kernel = bridge.parent / "prompts" / "kernel.md"
        kernel.parent.mkdir(parents=True, exist_ok=True)
        kernel.write_text("# OPERATOR KERNEL\n\nphase router\n", encoding="utf-8")
        (bridge / "kernel_path.txt").write_text(str(kernel), encoding="utf-8")
        status, payload = gui_api_dispatch(api, "GET", "/api/hermes/prompt",
                                           query={"kind": "kernel"})
        assert status == 200
        assert payload["exists"] is True
        assert "OPERATOR KERNEL" in payload["text"]

    def test_the_prompt_route_reports_a_missing_kernel(self, api, bridge):
        (bridge / "kernel_path.txt").write_text(
            "C:/definitely/not/here/kernel.md", encoding="utf-8")
        status, payload = gui_api_dispatch(api, "GET", "/api/hermes/prompt",
                                           query={"kind": "kernel"})
        assert status == 200
        assert payload["exists"] is False
        assert "could not be read" in payload["reason"]

    def test_the_status_route_surfaces_the_console_defaults(self, api, bridge):
        # The console is model-agnostic: the status route surfaces whatever
        # model the CLI published in console_defaults.json.  The current
        # default is longcat; the assertion checks the plumbing, not a
        # hardcoded model.
        (bridge / "console_defaults.json").write_text(
            '{"model": "meituan/longcat-2.5-preview:free", "provider": "nous", '
            '"reasoning": "none"}', encoding="utf-8")
        status, payload = gui_api_dispatch(api, "GET", "/api/hermes/status")
        assert status == 200
        assert payload["console_defaults"]["model"] == "meituan/longcat-2.5-preview:free"
        assert payload["console_defaults"]["reasoning"] == "none"


def gui_api_dispatch(api, method, path, query=None, body=None):
    from bugbounty.gui import api as gui_api
    return gui_api.dispatch(api, method, path, query=query or {}, body=body)


# The api/bridge fixtures follow the bridge test module's proven pattern.
@pytest.fixture
def api(tmp_path):
    from bugbounty.gui import api as gui_api
    from bugbounty.gui.runtime import build_backends
    data_dir = tmp_path / "gui-data"
    data_dir.mkdir()
    return gui_api.GuiApi(build_backends(data_dir=str(data_dir)))


@pytest.fixture
def bridge(api):
    from bugbounty.hermes_bridge import state as bridge_state
    return bridge_state.bridge_dir(str(api.b.data_dir))
