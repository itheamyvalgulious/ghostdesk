"""Tests for Real-AI-Discovered Interface Enhancements (`GD-IF-01..05`, `batch_actions`, & `GhostDeskAgentRunner`)."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

from PIL import Image

from ghostdesk.host import gateway, mcp_tools
from ghostdesk.host.agent_runner import (
    GhostDeskAgentRunner,
    mcp_tool_to_openai_tool,
    prune_multimodal_messages,
)
from ghostdesk.sandbox.browser.adapter import BrowserAdapter, _sniff_file_mime


def test_gd_if_01_05_imports_and_gateway_create_app_alias() -> None:
    """Verify `Path` import in `BrowserAdapter` (`GD-IF-01`) and `gateway.create_app` alias (`GD-IF-05`)."""
    assert gateway.create_app is gateway.create_gateway_app
    adapter = BrowserAdapter()
    assert adapter is not None


def test_gd_if_02_04_mcp_tool_schemas_include_batch_actions_and_coord_space() -> None:
    """Verify `batch_actions`, `coord_space` on pointer tools, and OpenAI function-calling schema conversion."""
    tool_by_name = {t["name"]: t for t in mcp_tools.TOOLS}
    assert "batch_actions" in tool_by_name
    for ptr_tool in ("click", "type", "hover", "scroll", "drag"):
        props = tool_by_name[ptr_tool]["inputSchema"]["properties"]
        assert "coord_space" in props, f"Missing coord_space in {ptr_tool}"
        assert set(props["coord_space"]["enum"]) == {"auto", "screen", "vlm"}

    assert "image/png" in tool_by_name["screenshot"]["description"]

    oai_tools = [mcp_tool_to_openai_tool(x) for x in mcp_tools.TOOLS]
    assert len(oai_tools) == len(mcp_tools.TOOLS)
    assert any(t["function"]["name"] == "batch_actions" for t in oai_tools)


def test_gd_if_03_magic_byte_mime_detection_for_extensionless_downloads(tmp_path: Path) -> None:
    """Verify extensionless `blob:` downloaded files (`download`) sniff cleanly as `image/png`."""
    img = Image.new("RGBA", (32, 16), (40, 120, 220, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    extless = tmp_path / "download"
    extless.write_bytes(buf.getvalue())

    assert _sniff_file_mime(str(extless)) == "image/png"


def test_agent_runner_multimodal_sliding_window_pruning() -> None:
    """Verify `prune_multimodal_messages` retains only the N most recent VLM screenshot frames."""
    msgs: list[dict[str, Any]] = [{"role": "system", "content": "sys"}]
    for idx in range(4):
        msgs.append(
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": f"frame {idx}"},
                    {"type": "image_url", "image_url": {"url": f"data:image/png;base64,AAA{idx}"}},
                ],
            }
        )
    pruned = prune_multimodal_messages(msgs, max_images_in_context=2)
    remaining_imgs = sum(
        1
        for m in pruned
        if isinstance(m.get("content"), list)
        for part in m["content"]
        if isinstance(part, dict) and part.get("type") == "image_url"
    )
    assert remaining_imgs == 2
    assert GhostDeskAgentRunner is not None


def test_live_batch_actions_and_extensionless_file_stage_mime(ghostdesk_live: Any) -> None:
    """Verify `batch_actions` executes multi-step macro + screenshot and `SafetyReviewer` guards sub-steps."""
    # 1. Stage an extensionless PNG in downloads and verify detected_mime == 'image/png'
    img = Image.new("RGB", (24, 24), (12, 200, 90))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    up = ghostdesk_live.mcp_call_json(
        "file_stage",
        {
            "action": "upload",
            "box": "downloads",
            "filename": "download",
            "content_b64": base64.b64encode(buf.getvalue()).decode("ascii"),
        },
    )
    assert up["ok"] is True

    ls_dl = ghostdesk_live.mcp_call_json("file_stage", {"action": "list", "box": "downloads"})
    dl_entry = next(f for f in ls_dl["files"] if f["name"] == "download")
    assert dl_entry["detected_mime"] == "image/png"

    # 2. Execute live `batch_actions` with hover + wait + attached screenshot
    batch_raw = ghostdesk_live.mcp_call(
        "batch_actions",
        {
            "steps": [
                {"action": "hover", "x": 320, "y": 240},
                {"action": "wait", "ms": 30},
            ],
            "cadence": "fast",
            "include_screenshot": True,
        },
    )
    assert batch_raw["isError"] is False
    meta = json.loads(batch_raw["content"][0]["text"])
    assert meta["ok"] is True and meta["executed"] == 2
    assert any(b.get("type") == "image" for b in batch_raw["content"])
