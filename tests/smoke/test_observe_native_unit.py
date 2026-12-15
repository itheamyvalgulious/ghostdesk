"""整合单测：Native Desktop 观测域（AT-SPI worker / 树遍历 / 全文 / 覆盖率补盲 /
ui_find / ui_action / 空窗判定）。无活桌面：假 AT-SPI 树 + 真子进程假 worker 脚本。

整合来源（本文件取代下列轮次文件，删旧留最强断言）：
- test_native_phase2_unit.py（§2.3/§2.4 oracle：radio 归一化、无名容器免深度、
  >200 字全文分页、active_window 作用域、覆盖率补盲、全文 ui_find）
- test_native_r1/r2/r7/r10/r12/r16/r17/r18/r19/r20_fixes_unit.py（每轮同场景
  重复用例合并为参数化/单例；预算类多文件重复合并为入口矩阵）

plan.md 验收矩阵映射（模块 2 Native 行 + 2.4/2.5）：
- 常驻 worker 热查询复用同进程；卡死/超时/EOF 后杀掉自愈（1.5s 硬超时路径）
  → test_worker_serve_protocol_warm_reuse / test_worker_timeout_kills_and_respawns
- 默认只扫 active_window 不被后台挤爆；window_id 作用域
  → test_traverse_target_pid_only_active_app / test_resolve_target_window_*
- 20 层无名 panel/filler 下深层按钮仍可见；命名链受深度预算裁剪并上报
  → test_unnamed_containers_do_not_consume_depth / test_named_deep_chain_*
- radio button 归一化为 radio → test_radio_button_maps_to_radio_not_checkbox
- >200 字文本可完整分页 → test_long_text_not_truncated_at_200_and_paginates
- 外框按钮 + 空主体触发内容区 OCR+SoM 补盲（覆盖率判定，非 interactive_cnt<3）
  → test_blind_spot_body_coverage_matrix（纯函数层；daemon 融合层见
    test_daemon_interaction_unit.py 的 blind-spot 融合用例）
- ui_find 全窗树（突破 250 渲染上限）+ OCR 回退 + @eN 注册
  → test_search_native_elements_beyond_render_cap /
    test_daemon_ui_find_native_full_tree_registers_refs /
    test_daemon_ui_find_ocr_fallback_when_atspi_misses
- ui_action(invoke/set_value) 闭环 → test_invoke_keeps_original_index_* /
  test_set_value_matrix（daemon 路由/锁层见 daemon 文件）

删除清单（自证类，理由见整合报告；行为均有等价或更强保留用例）：
- test_depth_budget_constants_and_clamp_source_consistent（读 atspi_worker.py
  源码断言常量文本；常量 14/64 已在命名链 meta 断言中行为化覆盖）
- test_accessible_action_names_dead_code_removed（仅断言符号不存在；其 entries
  行为断言已并入 invoke 用例）
- test_node_identity_and_traverse_never_query_description（与 r1 identity-once
  用例同场景，保留 r1 最强版）
"""

from __future__ import annotations

import asyncio
import builtins
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sys
import textwrap
import threading
import time
import types
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
from PIL import Image

from ghostdesk.models import UIElement
from ghostdesk.sandbox.desktop import app_launcher as launcher_mod
from ghostdesk.sandbox.desktop import atspi as atspi_mod
from ghostdesk.sandbox.desktop import ocr as ocr_mod
from ghostdesk.sandbox.desktop.ocr import RapidOcrEngine


# ---------------------------------------------------------------------------
# 统一假 AT-SPI 树（r1/phase2 超集：identity 计数、description、child hook）
# ---------------------------------------------------------------------------


class _States:
    VISIBLE = "visible"
    SHOWING = "showing"
    ENABLED = "enabled"
    SENSITIVE = "sensitive"
    FOCUSED = "focused"
    CHECKED = "checked"
    SELECTED = "selected"
    EXPANDED = "expanded"


class _StateSet:
    def __init__(self, states):
        self._states = set(states)

    def contains(self, state):
        return state in self._states


class _Rect:
    def __init__(self, bbox):
        self.x, self.y, self.width, self.height = bbox


class _Comp:
    def __init__(self, bbox):
        self._bbox = bbox

    def get_extents(self, _coord):
        return _Rect(self._bbox)


class _TextIface:
    def __init__(self, text):
        self._text = text

    def get_character_count(self):
        return len(self._text)

    def get_text(self, start, end):
        return self._text[int(start) : int(end)]


class _ActionIface:
    def __init__(self, names, recorder=None):
        self._names = list(names)
        self._recorder = recorder if recorder is not None else []

    def get_n_actions(self):
        return len(self._names)

    def get_action_name(self, idx):
        return self._names[idx]

    def do_action(self, idx):
        self._recorder.append(idx)
        return True


class _FakeAcc:
    def __init__(self, role, name="", bbox=(100, 100, 80, 30), children=(), pid=None,
                 text="", actions=(), description="",
                 states=("visible", "showing", "enabled", "sensitive")):
        self._role = role
        self._name = name
        self._bbox = bbox
        self._children = list(children)
        self._pid = pid
        self._text = text
        self._actions = list(actions)
        self._description = description
        self._states = tuple(states)
        self.identity_calls = {"role": 0, "name": 0, "description": 0}
        self.child_count_hook = None

    def get_state_set(self):
        return _StateSet(self._states)

    def get_role_name(self):
        self.identity_calls["role"] += 1
        return self._role

    def get_name(self):
        self.identity_calls["name"] += 1
        return self._name

    def get_description(self):
        self.identity_calls["description"] += 1
        return self._description

    def get_component_iface(self):
        return _Comp(self._bbox)

    def get_text_iface(self):
        return _TextIface(self._text) if self._text else None

    def get_action_iface(self):
        return _ActionIface(self._actions) if self._actions else None

    def get_value_iface(self):
        return None

    def get_child_count(self):
        if self.child_count_hook is not None:
            self.child_count_hook(self)
        return len(self._children)

    def get_child_at_index(self, idx):
        return self._children[idx] if 0 <= idx < len(self._children) else None

    def get_process_id(self):
        return self._pid or 0


class _FakeAtspi:
    StateType = _States

    class CoordType:
        SCREEN = "screen"


def _wrap(frame_children, pid=222, frame_title="Win"):
    frame = _FakeAcc("frame", frame_title, bbox=(0, 0, 1200, 900), children=frame_children)
    app = _FakeAcc("application", "App", children=[frame], pid=pid)
    return _FakeAcc("desktop", "", children=[app])


def _wrap_title(frame_title, frame_children, pid=222):
    return _wrap(frame_children, pid=pid, frame_title=frame_title)


def _btn(name):
    return _FakeAcc("push button", name, bbox=(10, 10, 90, 30), actions=["click"])


def _deep_tree(depth=20, named=False):
    node = _FakeAcc("push button", "DeepButton", bbox=(300, 400, 120, 40), actions=["click", "activate"])
    for i in range(depth):
        node = _FakeAcc("panel", f"L{i}" if named else "", bbox=(0, 0, 1200, 900), children=[node])
    return _wrap([node])


def _named_deep_tree(depth=20):
    node = _FakeAcc("push button", "DeepNamedBtn", bbox=(300, 400, 120, 40), actions=["click"])
    for i in range(depth):
        node = _FakeAcc("panel", f"L{i}", bbox=(0, 0, 1200, 900), children=[node])
    return _wrap([node])


# ---------------------------------------------------------------------------
# 1. 角色归一化（plan 2.3.3：radio 修复 + document 角色 + 空格变体）
# ---------------------------------------------------------------------------


def test_radio_button_maps_to_radio_not_checkbox():
    assert atspi_mod.ROLE_NORMALIZATION["radio button"] == "radio"
    assert "radio" in atspi_mod.INTERACTIVE_ROLES
    opt = _FakeAcc(
        "radio button", "Option A", bbox=(10, 10, 100, 24),
        states=("visible", "showing", "enabled", "sensitive", "checked"),
    )
    rec, _go = atspi_mod._extract_node_record(opt, _FakeAtspi, "App", 42, "Win", [0, 0, 800, 600], [0, 0, 0])
    assert rec is not None
    assert rec["role"] == "radio"
    assert rec["checks"] == {"checked": True}


def test_role_normalization_matrix():
    # Spaced/cased variants collapse (r1); document roles -> text_block (r16).
    cases = [
        ("tool bar", "toolbar"),
        ("Tool  Bar", "toolbar"),
        ("toolbar", "toolbar"),
        ("glass pane", "panel"),
        ("root pane", "panel"),
        ("document frame", "text_block"),
        ("document text", "text_block"),
        ("document web", "text_block"),
    ]
    for raw, want in cases:
        assert atspi_mod.normalize_atspi_role(raw) == want, raw
    assert atspi_mod.ROLE_NORMALIZATION["tool bar"] == "toolbar"
    assert atspi_mod.is_layout_container("glass pane", "") is True
    assert atspi_mod.group_header_title("tool bar", "Main Toolbar") == "Main Toolbar"


def test_document_nodes_flow_into_text_segments():
    # Records-level: document roles (raw) + label contribute segments (r16).
    records = [
        {"role": "document frame", "name": "FrameDoc", "value": None, "text": None},
        {"role": "document text", "name": "", "value": "TextVal", "text": None},
        {"role": "document web", "name": "WebDoc", "value": None, "text": None},
        {"role": "text_block", "name": "NormDoc", "value": None, "text": None},
        {"role": "label", "name": "OldLabel", "value": None, "text": None},
        {"role": "button", "name": "BtnName", "value": None, "text": None},
    ]
    out = atspi_mod.text_segments_from_accessible(records)
    assert out["text"] == "FrameDoc\nTextVal\nWebDoc\nNormDoc\nOldLabel"
    assert out["segment_count"] == 5

    # Traversal-level: document nodes keep Text and reach segments (r16).
    kids = [
        _FakeAcc("document web", "WebTitle", bbox=(0, 0, 900, 700), text="WebBody"),
        _FakeAcc("document frame", "FrameTitle", bbox=(0, 0, 900, 700)),
    ]
    frame = _FakeAcc("frame", "Win", bbox=(0, 0, 1200, 900), children=kids)
    app = _FakeAcc("application", "App", children=[frame], pid=4242)
    desktop = _FakeAcc("desktop", "", children=[app])
    records2, _meta = atspi_mod._traverse_desktop(desktop, _FakeAtspi, include_text=True)
    by_raw = {r.get("raw_role"): r for r in records2}
    assert by_raw["document web"]["text"] == "WebBody"
    out2 = atspi_mod.text_segments_from_accessible(records2)
    assert "WebBody" in out2["text"]
    assert "FrameTitle" in out2["text"]


# ---------------------------------------------------------------------------
# 2. 遍历深度预算（plan 2.3.3：无名容器不吃深度、命名链裁剪上报、硬顶）
# ---------------------------------------------------------------------------


def test_unnamed_containers_do_not_consume_depth():
    records, meta = atspi_mod._traverse_desktop(
        _deep_tree(depth=20), _FakeAtspi, max_depth=14, max_nodes=250
    )
    deep = [r for r in records if r.get("name") == "DeepButton"]
    assert deep, "deep button under 20 unnamed panels must stay visible within depth 14"
    assert deep[0]["depth"] <= 14
    assert deep[0]["actions"] == ["click", "activate"]
    assert meta["truncated"] is False

    # Well past the raw-depth hard top the walk must stop and say so.
    records2, meta2 = atspi_mod._traverse_desktop(
        _deep_tree(depth=200), _FakeAtspi, max_depth=14, max_nodes=250
    )
    assert not [r for r in records2 if r.get("name") == "DeepButton"]
    assert meta2["raw_depth_capped"] is True
    assert meta2["truncated"] is True


def test_named_deep_chain_pruned_at_default_and_visible_in_whole_tree():
    # Named panels consume depth: 20-layer chain pruned at observe default 14.
    records, meta = atspi_mod._traverse_desktop(
        _named_deep_tree(20), _FakeAtspi,
        max_depth=atspi_mod.DEFAULT_MAX_DEPTH, max_nodes=250,
    )
    assert not [r for r in records if r.get("name") == "DeepNamedBtn"]
    assert meta["max_depth"] == atspi_mod.DEFAULT_MAX_DEPTH == 14
    assert meta["eff_depth_capped"] is True
    assert meta["eff_depth_pruned_count"] >= 1
    assert meta["truncated"] is True

    # Whole-tree budget (hard top) makes it visible; overshoot clamps to 64.
    records, meta = atspi_mod._traverse_desktop(
        _named_deep_tree(20), _FakeAtspi,
        max_depth=atspi_mod.MAX_EFF_DEPTH_HARD, max_nodes=5000,
    )
    deep = [r for r in records if r.get("name") == "DeepNamedBtn"]
    assert deep, "named deep button must be visible in whole-tree depth budget"
    assert deep[0]["depth"] > 14
    assert meta["eff_depth_capped"] is False

    _r, meta2 = atspi_mod._traverse_desktop(
        _named_deep_tree(20), _FakeAtspi, max_depth=999, max_nodes=5000,
    )
    assert meta2["max_depth"] == atspi_mod.MAX_EFF_DEPTH_HARD == 64

    # Deeper than the hard top: still pruned and reported, never silent.
    records3, meta3 = atspi_mod._traverse_desktop(
        _named_deep_tree(80), _FakeAtspi, max_depth=9999, max_nodes=5000,
    )
    assert not [r for r in records3 if r.get("name") == "DeepNamedBtn"]
    assert meta3["max_depth"] == atspi_mod.MAX_EFF_DEPTH_HARD
    assert meta3["eff_depth_capped"] is True
    assert meta3["truncated"] is True


def test_resolve_eff_max_depth_three_layers():
    resolve = atspi_mod._resolve_eff_max_depth
    # Layer 1: observe default.
    assert resolve(None, None, 14) == 14
    assert resolve(None, 250, 14) == 14
    assert resolve(None, None, 20) == 20
    # Layer 2: whole-tree records budget infers the deep budget; explicit wins.
    assert resolve(None, 5000, 14) == atspi_mod.MAX_EFF_DEPTH_HARD
    assert resolve(None, 1000, 14) == atspi_mod.MAX_EFF_DEPTH_HARD
    assert resolve(20, 5000, 14) == 20
    # Layer 3: hard top clamps any explicit overshoot.
    assert resolve(999, None, 14) == atspi_mod.MAX_EFF_DEPTH_HARD


def test_depth_pruning_counted_separately():
    # Effective-depth pruning (named chain) counted apart from raw pruning (r2).
    node = _FakeAcc("push button", "DeepBtn", bbox=(10, 10, 90, 30), actions=["click"])
    for i in range(6):
        node = _FakeAcc("panel", f"L{i}", bbox=(0, 0, 1200, 900), children=[node])
    records, meta = atspi_mod._traverse_desktop(
        _wrap([node]), _FakeAtspi, max_depth=3, max_nodes=250
    )
    assert not [r for r in records if r.get("name") == "DeepBtn"]
    assert meta["eff_depth_capped"] is True
    assert meta["eff_depth_pruned_count"] >= 1
    assert meta["raw_depth_capped"] is False
    assert meta["raw_depth_pruned_count"] == 0
    assert meta["truncated"] is True
    assert meta["max_depth"] == 3

    node = _FakeAcc("push button", "DeepBtn", bbox=(10, 10, 90, 30), actions=["click"])
    for _ in range(20):
        node = _FakeAcc("panel", "", bbox=(0, 0, 1200, 900), children=[node])
    records, meta = atspi_mod._traverse_desktop(
        _wrap([node]), _FakeAtspi, max_depth=14, max_nodes=250, max_raw_depth=5
    )
    assert not [r for r in records if r.get("name") == "DeepBtn"]
    assert meta["raw_depth_capped"] is True
    assert meta["raw_depth_pruned_count"] >= 1
    assert meta["eff_depth_capped"] is False
    assert meta["eff_depth_pruned_count"] == 0
    assert meta["truncated"] is True


# ---------------------------------------------------------------------------
# 3. 遍历上限：records/visited/child/frame 截断须上报（r1+r2+r10 合并，
#    r2 的 counted 版含 records_capped/visited_capped 强断言，取代 r1 子集）
# ---------------------------------------------------------------------------


def test_traversal_caps_counted_consistently():
    buttons = [
        _FakeAcc("push button", f"B{i}", bbox=(10, 10 + i * 20, 90, 18), actions=["click"])
        for i in range(20)
    ]
    records, meta = atspi_mod._traverse_desktop(
        _wrap(list(buttons)), _FakeAtspi, max_depth=14, max_nodes=5
    )
    assert len(records) == 5
    assert meta["records_capped"] is True
    assert meta["visited_capped"] is False
    assert meta["truncated"] is True

    many = [
        _FakeAcc("push button", f"C{i}", bbox=(10, 10 + i * 20, 90, 18), actions=["click"])
        for i in range(50)
    ]
    records2, meta2 = atspi_mod._traverse_desktop(
        _wrap(many), _FakeAtspi, max_depth=14, max_nodes=250, max_visited_nodes=10
    )
    assert meta2["visited_nodes"] == 10
    assert meta2["visited_capped"] is True
    assert meta2["records_capped"] is False
    assert meta2["truncated"] is True
    assert len(records2) < 50

    # Budget consistency: default visited budget covers the records cap.
    _r, meta3 = atspi_mod._traverse_desktop(
        _wrap([_FakeAcc("push button", "Only", bbox=(10, 10, 90, 18), actions=["click"])]),
        _FakeAtspi, max_depth=14, max_nodes=250,
    )
    assert meta3["max_nodes"] == 250 and meta3["max_visited_nodes"] == 5000
    _r, meta4 = atspi_mod._traverse_desktop(
        _wrap([_FakeAcc("push button", "Only", bbox=(10, 10, 90, 18), actions=["click"])]),
        _FakeAtspi, max_depth=14, max_nodes=5000,
    )
    assert meta4["max_nodes"] == 5000 and meta4["max_visited_nodes"] == 5000


def test_traversal_child_and_frame_caps():
    # >96 children: first 96 recorded, truncation fully attributed (r10).
    buttons = [_btn(f"B{i}") for i in range(100)]
    container = _FakeAcc("panel", "List", bbox=(0, 0, 1200, 900), children=buttons)
    records, meta = atspi_mod._traverse_desktop(
        _wrap([container]), _FakeAtspi, max_depth=14, max_nodes=250
    )
    btn_recs = [r for r in records if r.get("role") == "button"]
    assert len(btn_recs) == 96
    assert {r.get("name") for r in btn_recs} == {f"B{i}" for i in range(96)}
    assert meta["truncated"] is True
    assert meta["traversal_truncated"] is True
    assert meta["child_truncated"] is True
    assert meta["child_capped"] is True
    assert meta["child_truncated_count"] == 4
    assert meta["max_children_per_node"] == 96
    assert meta["records_capped"] is False

    # Exactly 96: no truncation anywhere.
    buttons = [_btn(f"B{i}") for i in range(96)]
    container = _FakeAcc("panel", "List", bbox=(0, 0, 1200, 900), children=buttons)
    records, meta = atspi_mod._traverse_desktop(
        _wrap([container]), _FakeAtspi, max_depth=14, max_nodes=250
    )
    assert len([r for r in records if r.get("role") == "button"]) == 96
    assert meta["truncated"] is False
    assert meta["child_truncated"] is False
    assert meta["child_truncated_count"] == 0
    assert meta["child_capped"] is False

    # Frame fan-out over the cap is also attributed, not silent.
    frames = [
        _FakeAcc("frame", f"W{i}", bbox=(0, 0, 1200, 900), children=[_btn("X")])
        for i in range(33)
    ]
    app = _FakeAcc("application", "App", children=frames, pid=222)
    desktop = _FakeAcc("desktop", "", children=[app])
    _records, meta = atspi_mod._traverse_desktop(
        desktop, _FakeAtspi, max_depth=14, max_nodes=250
    )
    assert meta["truncated"] is True
    assert meta["child_truncated"] is True
    assert meta["child_truncated_count"] >= 1


def test_traversal_cycle_tree_terminates():
    button = _FakeAcc("push button", "CycleButton", bbox=(10, 10, 90, 30), actions=["click"])
    panel = _FakeAcc("panel", "", bbox=(0, 0, 1200, 900), children=[button])
    panel._children.append(panel)  # self-cycle
    button._children.append(panel)  # ancestor cycle
    desktop = _wrap([panel])
    records, meta = atspi_mod._traverse_desktop(desktop, _FakeAtspi, max_depth=14, max_nodes=250)
    names = [r.get("name") for r in records]
    assert names.count("CycleButton") == 1
    assert meta["cycle_skipped"] >= 1
    assert meta["visited_nodes"] < 100  # bounded, did not spin on the cycle


def test_traversal_identity_fetched_once_per_node():
    # Each get_role_name/get_name is one D-Bus IPC round-trip in production;
    # exactly-once + description-never-queried is the latency contract
    # (plan 2.3.1), observed at the IPC boundary fake. (r1 strongest;
    # r2/r7 duplicates merged away.)
    leaf = _FakeAcc(
        "push button", "Leaf", bbox=(10, 10, 90, 30), actions=["click"], description="leaf desc"
    )
    desktop = _wrap([_FakeAcc("panel", "", bbox=(0, 0, 1200, 900), children=[leaf])])
    records, _meta = atspi_mod._traverse_desktop(desktop, _FakeAtspi, max_depth=14, max_nodes=250)
    leaf_recs = [r for r in records if r.get("name") == "Leaf"]
    assert leaf_recs
    assert leaf.identity_calls == {"role": 1, "name": 1, "description": 0}
    assert "description" not in leaf_recs[0]


def test_traverse_on_record_streams_during_walk():
    seen: list[str] = []
    gate_seen: list[list[str]] = []
    button2 = _FakeAcc("push button", "B2", bbox=(10, 60, 90, 30), actions=["click"])
    gate = _FakeAcc("panel", "Gate", bbox=(0, 0, 1200, 900), children=[button2])
    gate.child_count_hook = lambda _node: gate_seen.append(list(seen))
    button1 = _FakeAcc("push button", "B1", bbox=(10, 10, 90, 30), actions=["click"])
    desktop = _wrap([button1, gate])
    records, _meta = atspi_mod._traverse_desktop(
        desktop, _FakeAtspi, max_depth=14, max_nodes=250,
        on_record=lambda r: seen.append(r.get("name") or ""),
    )
    assert [r.get("name") for r in records] == ["Win", "B1", "B2"]
    assert seen == ["Win", "B1", "B2"]
    # Gate's subtree was only enumerated after B1's record had already
    # been delivered (incremental), not batched after the whole walk.
    assert gate_seen and gate_seen[0] == ["Win", "B1"]


# ---------------------------------------------------------------------------
# 4. 邻居定位符 + 零尺寸文本（r16/r17 合并）
# ---------------------------------------------------------------------------


def _node(name, pid=42, title="Win", path=(0, 0, 0), **extra):
    base = {
        "kind": "node",
        "role": "button",
        "raw_role": "push button",
        "name": name,
        "value": None,
        "text": None,
        "text_truncated": False,
        "actions": ["click"],
        "action_entries": [{"index": 0, "name": "click"}],
        "states": [],
        "bbox": [10, 10, 80, 30],
        "app_name": "Fake",
        "app_pid": pid,
        "frame_title": title,
        "frame_bbox": [0, 0, 800, 600],
        "atspi_path": list(path),
    }
    base.update(extra)
    return base


def _text_node(seg, pid=42, path=(0, 0, 0)):
    return _node(
        seg, pid=pid, path=path, role="text_block", raw_role="label",
        text=seg, actions=[], action_entries=[],
    )


def _stub_worker(collector, records, payload=None, timed_out=False):
    calls = {"n": 0}

    async def _fake(op, args, timeout_sec=None):
        calls["n"] += 1
        return (list(records), dict(payload or {"kind": "done", "ok": True, "visited_nodes": 1}), timed_out)

    collector._call_worker = _fake  # type: ignore[method-assign]
    return calls


def test_traversal_records_carry_parent_and_sibling_locators():
    kids = [
        _FakeAcc("push button", "BtnA", bbox=(10, 10, 80, 30)),
        _FakeAcc("push button", "BtnB", bbox=(10, 60, 80, 30)),
    ]
    frame = _FakeAcc("frame", "Win", bbox=(0, 0, 1200, 900), children=kids)
    app = _FakeAcc("application", "App", children=[frame], pid=4242)
    desktop = _FakeAcc("desktop", "", children=[app])

    records, _meta = atspi_mod._traverse_desktop(desktop, _FakeAtspi)
    btns = sorted(
        (r for r in records if r.get("name") in ("BtnA", "BtnB")),
        key=lambda r: r["sibling_index"],
    )
    assert [r["name"] for r in btns] == ["BtnA", "BtnB"]
    assert btns[0]["parent_path"] == btns[1]["parent_path"] == [0, 0]
    assert [r["sibling_index"] for r in btns] == [0, 1]
    assert all(r["atspi_path"][:2] == [0, 0] for r in btns)


def test_collect_handle_derives_neighbours_from_path_only_records():
    async def scenario():
        collector = atspi_mod.AtspiCollector()
        try:
            recs = [
                _node("BtnA", path=(0, 0, 0)),
                _node("BtnB", path=(0, 0, 1), bbox=[10, 60, 80, 30]),
                _node("BtnC", path=(0, 0, 1, 0), bbox=[10, 110, 80, 30]),
            ]
            _stub_worker(collector, recs)
            els, meta = await collector.collect(screen_size=(1920, 1080))
            assert meta["error_code"] is None
            by_name = {e.name: e for e in els}
            ha, hb, hc = (by_name[n].backend_handle for n in ("BtnA", "BtnB", "BtnC"))
            assert ha["parent_path"] == hb["parent_path"] == [0, 0]
            assert (ha["sibling_index"], hb["sibling_index"]) == (0, 1)
            assert hc["parent_path"] == [0, 0, 1]
            assert hc["sibling_index"] == 0
        finally:
            await collector.close()

    asyncio.run(scenario())


def test_zero_size_text_kept_only_with_include_text():
    # extract-record level (r17 x2)
    acc = _FakeAcc("text", "", bbox=(10, 10, 0, 0), text="ZeroPara")
    rec, _go = atspi_mod._extract_node_record(
        acc, _FakeAtspi, "App", 42, "Win", [0, 0, 800, 600], [0, 0, 0], include_text=True
    )
    assert rec is not None
    assert rec["bbox"] == [10, 10, 0, 0]
    assert rec["text"] == "ZeroPara"

    lbl = _FakeAcc("label", "ZeroLabel", bbox=(10, 10, 0, 20))
    rec2, _ = atspi_mod._extract_node_record(
        lbl, _FakeAtspi, "App", 42, "Win", [0, 0, 800, 600], [0, 0, 1], include_text=True
    )
    assert rec2 is not None
    assert rec2["name"] == "ZeroLabel"

    btn = _FakeAcc("push button", "ZeroBtn", bbox=(10, 10, 0, 0))
    rec, _go = atspi_mod._extract_node_record(
        btn, _FakeAtspi, "App", 42, "Win", [0, 0, 800, 600], [0, 0, 0], include_text=True
    )
    assert rec is None  # interactive but non-text: size filter unchanged

    txt = _FakeAcc("text", "", bbox=(10, 10, 0, 0), text="ZeroPara")
    rec2, _ = atspi_mod._extract_node_record(
        txt, _FakeAtspi, "App", 42, "Win", [0, 0, 800, 600], [0, 0, 1], include_text=False
    )
    assert rec2 is None  # no include_text: historical filter unchanged

    # traversal level (r17)
    kids = [
        _FakeAcc("text", "", bbox=(10, 10, 0, 0), text="ZeroPara"),
        _FakeAcc("push button", "ZeroBtn", bbox=(10, 40, 0, 0)),
        _FakeAcc("push button", "RealBtn", bbox=(10, 80, 80, 30)),
    ]
    records, _meta = atspi_mod._traverse_desktop(_wrap(kids), _FakeAtspi, include_text=True)
    names = [r.get("name") for r in records]
    assert "RealBtn" in names
    assert "ZeroBtn" not in names
    out = atspi_mod.text_segments_from_accessible(records)
    assert "ZeroPara" in out["text"]  # scrolled-off paragraph is readable

    records2, _ = atspi_mod._traverse_desktop(_wrap(kids), _FakeAtspi, include_text=False)
    out2 = atspi_mod.text_segments_from_accessible(records2)
    assert "ZeroBtn" not in [r.get("name") for r in records2]
    assert "ZeroPara" not in out2["text"]


def test_collect_zero_size_text_element_kept_only_with_include_text():
    async def scenario():
        collector = atspi_mod.AtspiCollector()
        try:
            rec = _text_node("ZeroBody", path=(0, 0, 1))
            rec["name"] = "ZeroLabel"
            rec["bbox"] = [10, 10, 0, 0]

            async def fake_worker(op, args, timeout_sec=None):
                return ([dict(rec)], {"kind": "done", "ok": True}, False)

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            els, meta = await collector.collect(
                screen_size=(1920, 1080), include_text=True
            )
            assert [e.name for e in els] == ["ZeroLabel"]
            assert els[0].backend_handle["text"] == "ZeroBody"
            assert meta["error_code"] is None

            els2, _meta2 = await collector.collect(
                screen_size=(1920, 1080), include_text=False
            )
            assert els2 == []
        finally:
            await collector.close()

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 5. 全文：>200 字不截断 + 分页 + 每节点 20k 截断标记 + 三路径口径一致
#    （phase2 + r1 + r12 合并；plan 2.3.4）
# ---------------------------------------------------------------------------


def test_long_text_not_truncated_at_200_and_paginates():
    long_text = "lorem ipsum " * 60  # 720 chars
    node = _FakeAcc("text", "", bbox=(10, 10, 600, 200), text=long_text)
    rec, _go = atspi_mod._extract_node_record(
        node, _FakeAtspi, "App", 42, "Win", [0, 0, 800, 600], [0, 0, 0], include_text=True
    )
    assert rec is not None
    assert len(rec["text"]) > 200
    page = atspi_mod.paginate_text_segments([long_text], offset=700, max_chars=100)
    assert page["total_chars"] > 200
    assert page["truncated"] is False  # 700+20 reaches the end (segments are stripped/joined)
    first = atspi_mod.paginate_text_segments([long_text], offset=0, max_chars=100)
    assert len(first["text"]) == 100
    assert first["truncated"] is True
    assert first["next_offset"] == 100


def test_extract_text_flags_node_truncation():
    # Record level: per-node 20k cap flagged with original size (r1).
    long_text = "y" * 25000
    node = _FakeAcc("text", "", bbox=(10, 10, 600, 200), text=long_text)
    rec, _go = atspi_mod._extract_node_record(
        node, _FakeAtspi, "App", 42, "Win", [0, 0, 800, 600], [0, 0, 0], include_text=True
    )
    assert rec is not None
    assert len(rec["text"]) == 20000
    assert rec["text_truncated"] is True
    assert rec["text_original_chars"] == 25000

    # Collector level: node flag must surface even when pagination alone
    # would report truncated=False (r1).
    collector = atspi_mod.AtspiCollector()
    el = UIElement(
        ref="",
        source="atspi",
        role="textbox",
        name="Big",
        value=None,
        states=[],
        bbox_screen=[0, 0, 100, 20],
        center=[50, 10],
        backend_handle={"text": "z" * 20000, "text_truncated": True, "text_original_chars": 30000},
    )

    async def _fake_call_worker(op, args, timeout_sec=None):  # no resident payload -> fallback
        return ([], {}, False)

    async def _fake_collect(**kwargs):
        return ([el], {"timed_out": False, "text_truncated": True})

    async def scenario():
        collector._call_worker = _fake_call_worker  # type: ignore[method-assign]
        collector.collect = _fake_collect  # type: ignore[method-assign]
        out = await collector.extract_text(max_chars=999999)
        assert out["text_truncated"] is True
        assert out["node_text_truncated"] is True
        assert out["truncated"] is True
        assert out["total_chars"] == 20000

    asyncio.run(scenario())
    assert collector._proc is None


class _SegAcc:
    """Worker-serve-side fake (no identity counting needed here)."""

    def __init__(self, role, name="", bbox=(10, 10, 300, 30), children=(), text=""):
        self._role, self._name, self._bbox = role, name, bbox
        self._children, self._text = list(children), text

    def get_state_set(self):
        return _StateSet(("visible", "showing", "enabled", "sensitive"))

    def get_role_name(self): return self._role
    def get_name(self): return self._name
    def get_component_iface(self): return _Comp(self._bbox)
    def get_text_iface(self): return _TextIface(self._text) if self._text else None
    def get_action_iface(self): return None
    def get_value_iface(self): return None
    def get_child_count(self): return len(self._children)
    def get_child_at_index(self, i): return self._children[i] if 0 <= i < len(self._children) else None
    def get_process_id(self): return 0


def _install_seg_gi(monkeypatch, desktop):
    gi = types.ModuleType("gi")
    gi.require_version = lambda *_a, **_k: None  # type: ignore[attr-defined]
    repo = types.ModuleType("gi.repository")

    class _FakeAtspiMod:
        StateType = _States

        class CoordType:
            SCREEN = "screen"

        @staticmethod
        def get_desktop(_n):
            return desktop

    repo.Atspi = _FakeAtspiMod  # type: ignore[attr-defined]
    gi.repository = repo  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "gi", gi)
    monkeypatch.setitem(sys.modules, "gi.repository", repo)


def _seg_desktop():
    kids = [
        _SegAcc("text", "", text="Alpha"),
        _SegAcc("label", "BetaName", bbox=(10, 50, 300, 30)),
        _SegAcc("heading", "", bbox=(10, 90, 300, 30), text="Gamma"),
    ]
    frame = _SegAcc("frame", "Win", bbox=(0, 0, 1200, 900), children=kids)
    app = _SegAcc("application", "App", children=[frame])
    return _SegAcc("desktop", "", children=[app])


def test_text_segments_three_paths_consistent(monkeypatch, capsys):
    # Serve-streamed records / record-shaped / element-shaped assemblies must
    # agree exactly (incl. pagination + truncation flags), and the serve
    # `done` must not carry a whole-text payload (parent assembles). (r12)
    _install_seg_gi(monkeypatch, _seg_desktop())
    req = {
        "id": 7,
        "op": "extract_text",
        "args": {"offset": 0, "max_chars": 6000, "max_depth": 64, "max_nodes": 1000},
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(req) + "\n"))
    assert atspi_mod._worker_main(["--serve"]) == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.strip()]
    node_records = [x for x in lines if x.get("kind") == "node"]
    done = lines[-1]
    assert done.get("kind") == "done"
    assert "text_payload" not in done
    serve_payload = atspi_mod._text_segments_from_accessible(node_records)

    def _elem_from_node(n):
        return UIElement(
            ref="",
            source="atspi",
            role=str(n.get("role") or ""),
            name=str(n.get("name") or ""),
            value=n.get("value"),
            states=[],
            bbox_screen=[10, 10, 80, 30],
            center=[50, 25],
            backend_handle={
                "text": n.get("text"),
                "text_truncated": bool(n.get("text_truncated")),
            },
        )

    elements = [_elem_from_node(n) for n in node_records]
    from_records = atspi_mod._text_segments_from_accessible(node_records)
    from_elements = atspi_mod._text_segments_from_accessible(elements)
    assert from_records == from_elements == serve_payload
    assert from_records["segment_count"] == 3
    full = "Alpha\nBetaName\nGamma"
    assert from_records["text"] == full
    assert from_records["total_chars"] == len(full)

    paged_r = atspi_mod._text_segments_from_accessible(node_records, offset=2, max_chars=5)
    paged_e = atspi_mod._text_segments_from_accessible(elements, offset=2, max_chars=5)
    assert paged_r == paged_e
    assert paged_r["text"] == full[2:7]
    assert paged_r["next_offset"] == 7

    trunc_records = node_records + [
        {"role": "heading", "text": "Delta", "name": "", "value": None, "text_truncated": True}
    ]
    trunc_elements = elements + [
        UIElement(
            ref="", source="atspi", role="heading", name="", value=None, states=[],
            bbox_screen=[10, 10, 80, 30], center=[50, 25],
            backend_handle={"text": "Delta", "text_truncated": True},
        )
    ]
    tr = atspi_mod._text_segments_from_accessible(trunc_records)
    te = atspi_mod._text_segments_from_accessible(trunc_elements)
    assert tr == te
    assert tr["text_truncated"] is True and tr["node_text_truncated"] is True
    assert tr["truncated"] is True
    assert tr["segment_count"] == 4

    # Public name (daemon import target) is the same function.
    assert atspi_mod.text_segments_from_accessible is atspi_mod._text_segments_from_accessible


# ---------------------------------------------------------------------------
# 6. 窗口作用域与空窗判定（phase2 + r7/r12/r16/r2 合并；plan 2.3.2 与
#    「window 作用域不得整桌面泄漏」）
# ---------------------------------------------------------------------------

_WINDOWS = [
    {"id": 2, "pid": 42, "name": "Win",
     "content_rect_screen": {"x": 0, "y": 0, "width": 800, "height": 600}},
    {"id": 3, "pid": 43, "name": "Other",
     "content_rect_screen": {"x": 0, "y": 0, "width": 800, "height": 600}},
]


def test_traverse_target_pid_only_active_app():
    bg_frame = _FakeAcc("frame", "Background", bbox=(0, 0, 1200, 900), children=[
        _FakeAcc("push button", "BgButton", bbox=(10, 10, 90, 30))
    ])
    bg_app = _FakeAcc("application", "BgApp", children=[bg_frame], pid=111)
    fg_frame = _FakeAcc("frame", "Foreground", bbox=(0, 0, 1200, 900), children=[
        _FakeAcc("push button", "FgButton", bbox=(10, 10, 90, 30))
    ])
    fg_app = _FakeAcc("application", "FgApp", children=[fg_frame], pid=222)
    desktop = _FakeAcc("desktop", "", children=[bg_app, fg_app])
    records, _meta = atspi_mod._traverse_desktop(
        desktop, _FakeAtspi, max_depth=14, max_nodes=250, target_pid=222
    )
    names = [r.get("name") for r in records]
    assert "FgButton" in names
    assert "BgButton" not in names


def test_frame_title_matching_matrix():
    # Reverse containment (frame ⊆ needle) + case/whitespace folding (r7).
    records, meta = atspi_mod._traverse_desktop(
        _wrap_title("My Doc", [_btn("Btn")]), _FakeAtspi,
        target_frame_title="my   DOCUMENT  - Editor",
    )
    assert [r.get("name") for r in records if r.get("name") == "Btn"]
    assert meta["frame_title_missing"] is False
    records2, meta2 = atspi_mod._traverse_desktop(
        _wrap_title("  My   Document Window ", [_btn("Btn")]), _FakeAtspi,
        target_frame_title="document   WINDOW",
    )
    assert [r.get("name") for r in records2 if r.get("name") == "Btn"]
    assert meta2["frame_title_missing"] is False
    assert atspi_mod._frame_title_matches("My Doc - Editor", "my doc") is True
    assert atspi_mod._frame_title_matches("doc", "My Document") is True
    assert atspi_mod._frame_title_matches("Other", "My Doc") is False

    # Empty frame title: window passes, flagged missing (r7).
    records, meta = atspi_mod._traverse_desktop(
        _wrap_title("", [_btn("Btn")]), _FakeAtspi,
        target_frame_title="Anything - Sway Title",
    )
    assert [r.get("name") for r in records if r.get("name") == "Btn"]
    assert meta["frame_title_missing"] is True

    # Unrelated title excluded; empty needle disables filtering (r7).
    records, meta = atspi_mod._traverse_desktop(
        _wrap_title("My Doc", [_btn("Btn")]), _FakeAtspi,
        target_frame_title="Other App",
    )
    assert not [r for r in records if r.get("name") == "Btn"]
    assert meta["frame_title_missing"] is False

    for needle in (None, "", "   "):
        records2, meta2 = atspi_mod._traverse_desktop(
            _wrap_title("Whatever", [_btn("Btn")]), _FakeAtspi,
            target_frame_title=needle,
        )
        assert [r.get("name") for r in records2 if r.get("name") == "Btn"]
        assert meta2["frame_title_missing"] is False


def test_fix_wayland_offset_per_window_and_stat_cached():
    # Per-window (not per-node) offset decision (r12): the far-edge node of
    # the right-half window must shift together with its sibling.
    windows = [
        {"id": 2, "pid": 42, "name": "RightWin",
         "content_rect_screen": {"x": 960, "y": 0, "width": 960, "height": 1080}},
        {"id": 3, "pid": 43, "name": "LeftWin",
         "content_rect_screen": {"x": 0, "y": 0, "width": 960, "height": 1080}},
        {"id": 4, "pid": 44, "name": "PlacedWin",
         "content_rect_screen": {"x": 500, "y": 100, "width": 800, "height": 600}},
    ]

    def _n(name, pid, title, frame_bbox, bbox):
        return {
            "role": "button", "name": name, "app_pid": pid, "app_name": "App",
            "frame_title": title, "frame_bbox": frame_bbox, "bbox": list(bbox),
        }

    nodes = [
        _n("RightLeft", 42, "RightWin", [0, 0, 1200, 1080], [40, 100, 80, 30]),
        _n("RightFar", 42, "RightWin", [0, 0, 1200, 1080], [1150, 200, 50, 30]),
        _n("LeftNode", 43, "LeftWin", [0, 0, 960, 1080], [40, 100, 80, 30]),
        _n("PlacedNode", 44, "PlacedWin", [500, 100, 800, 600], [600, 200, 80, 30]),
    ]
    out = atspi_mod.fix_wayland_offset(nodes, windows)
    by_name = {n["name"]: n for n in out}
    assert by_name["RightLeft"]["bbox"] == [1000, 100, 80, 30]
    assert by_name["RightFar"]["bbox"] == [2110, 200, 50, 30]
    assert by_name["RightLeft"]["wayland_offset_applied"] == [960, 0]
    assert by_name["RightFar"]["wayland_offset_applied"] == [960, 0]
    assert by_name["RightLeft"]["window_id"] == 2
    assert by_name["RightFar"]["window_id"] == 2
    assert by_name["LeftNode"]["bbox"] == [40, 100, 80, 30]
    assert "wayland_offset_applied" not in by_name["LeftNode"]
    assert by_name["LeftNode"]["window_id"] == 3
    assert by_name["PlacedNode"]["bbox"] == [600, 200, 80, 30]
    assert "wayland_offset_applied" not in by_name["PlacedNode"]
    assert by_name["PlacedNode"]["window_id"] == 4


def test_fix_wayland_offset_reads_each_stat_once_per_call(monkeypatch):
    # The offset probe reads /proc/<pid>/stat per pid; per-call caching must
    # keep it to one read however many nodes share the pid (r16; the count
    # is at the OS boundary, where each read is a real syscall).
    pid = os.getpid()
    target = f"/proc/{pid}/stat"
    counts = {"n": 0}
    real_open = builtins.open

    def counting_open(file, *args, **kwargs):
        if isinstance(file, str) and file == target:
            counts["n"] += 1
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", counting_open)
    nodes = [
        {
            "role": "button",
            "name": f"N{i}",
            "bbox": [10, 10, 80, 30],
            "frame_bbox": [0, 0, 800, 600],
            "frame_title": "Win",
            "app_name": "Fake",
            "app_pid": pid,
        }
        for i in range(24)
    ]
    sway = [
        {"id": 1, "pid": 999999, "name": "Win",
         "content_rect_screen": {"x": 0, "y": 0, "width": 800, "height": 600}}
    ]
    out = atspi_mod.fix_wayland_offset(nodes, sway)
    assert len(out) == 24
    assert counts["n"] == 1, f"stat read {counts['n']} times for one pid in one call"


def test_empty_window_stub_matrix():
    # Known-window empty semantics at the collector boundary (r16 x5 merged):
    # clean empty -> empty_window ok; unknown -> window_not_found without
    # traversing; timeout empty keeps timeout meta (never relabelled).
    async def scenario():
        collector = atspi_mod.AtspiCollector()
        try:
            # Known window, clean empty completion.
            _stub_worker(collector, [])
            els, meta = await collector.collect(
                sway_windows=_WINDOWS, window_id=2, screen_size=(1920, 1080)
            )
            assert els == []
            assert meta["error_code"] is None
            assert meta["empty_window"] is True
            assert meta["timed_out"] is False
            assert meta["raw_count"] == 0
            assert meta["element_count"] == 0

            # Unknown window: structured error, worker never invoked.
            calls = _stub_worker(collector, [])
            els, meta = await collector.collect(
                sway_windows=_WINDOWS, window_id=999, screen_size=(1920, 1080)
            )
            assert els == []
            assert meta["error_code"] == "window_not_found"
            assert meta["empty_window"] is False
            assert meta["known_window_ids"] == [2, 3]
            assert calls["n"] == 0

            # Known window with nodes: unchanged.
            _stub_worker(collector, [_node("WinBtn", pid=42, title="Win")])
            els, meta = await collector.collect(
                sway_windows=_WINDOWS, window_id=2, screen_size=(1920, 1080)
            )
            assert [e.name for e in els] == ["WinBtn"]
            assert meta["error_code"] is None
            assert meta["empty_window"] is False

            # Worker returned only the Other window's node: attributed set
            # empty + clean -> empty ok for window 2; OtherBtn must not leak.
            _stub_worker(collector, [_node("OtherBtn", pid=43, title="Other")])
            els, meta = await collector.collect(
                sway_windows=_WINDOWS, window_id=2, screen_size=(1920, 1080)
            )
            assert els == []
            assert meta["error_code"] is None
            assert meta["empty_window"] is True

            # Timeout empty: timeout meta preserved, not relabelled empty.
            _stub_worker(collector, [], payload={}, timed_out=True)
            els, meta = await collector.collect(
                sway_windows=_WINDOWS, window_id=2, screen_size=(1920, 1080)
            )
            assert els == []
            assert meta["timed_out"] is True
            assert meta["empty_window"] is False
            assert meta["error_code"] != "window_not_found"
        finally:
            await collector.close()

    asyncio.run(scenario())


def _write_script(tmp_path: Path, body: str, name: str = "fake_script.py") -> Path:
    # dedent: triple-quoted f-string bodies are indented in source (r2口径);
    # concatenated col-0 bodies are unaffected (common prefix is empty).
    script = tmp_path / name
    script.write_text(textwrap.dedent(body), encoding="utf-8")
    return script


def test_collect_window_scoping_real_worker_no_spawn_no_leak(tmp_path: Path):
    # Real-subprocess proof: unknown window_id never spawns the worker
    # (marker file + _proc None), collect AND extract_text; known window
    # traverses targeted; a worker returning only Other-window nodes does
    # not leak into the requested window. (r2 + r12 merged)
    async def scenario():
        m = tmp_path / "spawned.marker"
        script = _write_script(
            tmp_path,
            f"""
            import json, sys
            open({str(m)!r}, "w").write("spawned")
            for line in sys.stdin:
                req = json.loads(line)
                rid = req.get("id")
                sys.stdout.write(json.dumps({{"id": rid, "kind": "node", "role": "button", "raw_role": "push button", "name": "WinBtn", "value": None, "text": None, "actions": ["click"], "states": [], "bbox": [10, 10, 80, 30], "app_name": "Fake", "app_pid": 42, "frame_title": "Win", "frame_bbox": [0, 0, 800, 600], "atspi_path": [0, 0, 0]}}) + "\\n")
                sys.stdout.write(json.dumps({{"id": rid, "kind": "done", "ok": True, "truncated": False, "visited_nodes": 3, "max_visited_nodes": 5000}}) + "\\n")
                sys.stdout.flush()
            """,
            name="marker_serve.py",
        )
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        wins = [
            {"id": 1, "pid": 42, "name": "Win",
             "content_rect_screen": {"x": 0, "y": 0, "width": 800, "height": 600}},
            {"id": 2, "pid": 43, "name": "Other",
             "content_rect_screen": {"x": 0, "y": 0, "width": 800, "height": 600}},
        ]
        assert collector._target_window(wins, 999, None)[2]["error_code"] == "window_not_found"
        assert collector._target_window(wins, 999, None)[2]["known_window_ids"] == [1, 2]
        assert collector._target_window(wins, 1, None) == (42, "Win", None)
        assert collector._target_window(wins, None, 7) == (7, None, None)

        elements, meta = await collector.collect(
            sway_windows=wins, window_id=999, screen_size=(1920, 1080)
        )
        assert elements == []
        assert meta["error_code"] == "window_not_found"
        assert meta["known_window_ids"] == [1, 2]
        assert meta["window_id"] == 999
        assert meta["partial"] is False and meta["timed_out"] is False
        assert collector._proc is None
        assert not m.exists()

        text = await collector.extract_text(sway_windows=wins, window_id=999)
        assert text["error_code"] == "window_not_found"
        assert text["known_window_ids"] == [1, 2]
        assert text["text"] == "" and text["total_chars"] == 0
        assert not m.exists()

        try:
            elements, meta = await collector.collect(
                sway_windows=wins, window_id=1, screen_size=(1920, 1080)
            )
            assert [e.name for e in elements] == ["WinBtn"]
            assert meta["error_code"] is None
            assert meta["target_pid"] == 42
            assert meta["target_frame_title"] == "Win"
            assert m.exists()
        finally:
            await collector.close()

        # Leak-guard script: worker ignores scoping, returns Other only.
        other = _node("OtherBtn", pid=43, title="Other")
        other.pop("id", None)
        leak_script = _write_script(
            tmp_path,
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    rid = req.get('id')\n"
            f"    node = {other!r}\n"
            "    node = {'id': rid, **node}\n"
            "    sys.stdout.write(json.dumps(node) + '\\n')\n"
            "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True, 'visited_nodes': 2}) + '\\n')\n"
            "    sys.stdout.flush()\n",
            name="leak_serve.py",
        )
        collector2 = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(leak_script)])
        try:
            els, meta = await collector2.collect(
                sway_windows=_WINDOWS, window_id=2, screen_size=(1920, 1080)
            )
            assert els == []
            assert meta["error_code"] is None
            assert meta["empty_window"] is True
            assert meta["window_id"] == 2
            assert meta["element_count"] == 0

            els, meta = await collector2.collect(
                sway_windows=_WINDOWS, window_id=3, screen_size=(1920, 1080)
            )
            assert [e.name for e in els] == ["OtherBtn"]
            assert meta["error_code"] is None
            for key in ("truncated", "partial", "child_truncated_count",
                        "traversal_truncated", "visited_nodes", "timed_out"):
                assert key in meta, key
        finally:
            await collector2.close()

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 7. Worker 传输真实子进程行为（phase2/r1/r2/r7/r10/r12/r20 合并）
#    标签 [SLOW-REAL] = 真子进程 + 真实时序，保留但收敛于同一用例内多路断言。
# ---------------------------------------------------------------------------


def _serve_script(tmp_path: Path, body: str, name: str = "fake_serve.py") -> Path:
    script = tmp_path / name
    script.write_text(body, encoding="utf-8")
    return script


def _assert_pid_dead(pid: int) -> None:
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return
    raise AssertionError(f"pid {pid} still alive (expected killed+reaped)")


def _node_dict(name, pid=42, title="Win", **extra):
    rec = {
        "id": 1,
        "kind": "node",
        "role": "button",
        "raw_role": "push button",
        "name": name,
        "value": None,
        "text": None,
        "text_truncated": False,
        "actions": ["click"],
        "action_entries": [{"index": 0, "name": "click"}],
        "states": [],
        "bbox": [10, 10, 80, 30],
        "app_name": "Fake",
        "app_pid": pid,
        "frame_title": title,
        "frame_bbox": [0, 0, 800, 600],
        "atspi_path": [0, 0, 0],
    }
    rec.update(extra)
    return rec


def _node_line(indent: str) -> str:
    return (
        f"{indent}sys.stdout.write(json.dumps({{'id': rid, 'kind': 'node', 'role': 'button', "
        "'raw_role': 'push button', 'name': nm, 'value': None, 'text': None, "
        "'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], "
        "'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', "
        f"'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 0]}}) + '\\n')\n"
    )


def test_worker_serve_protocol_warm_reuse(tmp_path: Path):
    # [SLOW-REAL] Resident serve protocol + warm-process reuse (phase2 core).
    script = tmp_path / "fake_serve.py"
    script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': 'Hello', 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0,0,800,600], 'atspi_path': [0,0,0]}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert len(elements) == 1
            assert elements[0].name == "Hello"
            assert elements[0].backend_handle["actions"] == ["click"]
            assert meta["resident"] is True
            pid1 = collector.worker_pid
            elements2, _meta2 = await collector.collect(screen_size=(1920, 1080))
            assert collector.worker_pid == pid1  # same warm process
            assert len(elements2) == 1
        finally:
            await collector.close()

    asyncio.run(scenario())


def test_worker_timeout_kills_and_respawns():
    # [SLOW-REAL] Hard timeout -> SIGKILL + lazy respawn (plan 2.3.1).
    async def scenario():
        collector = atspi_mod.AtspiCollector(
            worker_cmd=[sys.executable, "-c", "import time; time.sleep(30)"]
        )
        _records, _payload, timed_out = await collector._call_worker("collect", {}, timeout_sec=0.2)
        assert timed_out is True
        assert collector._proc is None
        assert collector.worker_pid is None
        proc = await collector._ensure_worker()
        assert proc is not None and proc.pid > 0
        first_pid = proc.pid
        await collector.close()
        assert proc.returncode is not None
        assert collector.worker_pid is None
        assert first_pid > 0

    asyncio.run(scenario())


def test_worker_reads_single_line_over_64kib(tmp_path: Path):
    # [SLOW-REAL] A >64 KiB single NDJSON line succeeds (8 MiB limit).
    script = _serve_script(
        tmp_path,
        "import json, sys\n"
        "big = 'x' * 70000\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': big, 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0,0,800,600], 'atspi_path': [0,0,0]}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert len(elements) == 1
            assert len(elements[0].name) > 64 * 1024
            assert meta["resident"] is True
            assert meta["worker_stream_error"] is None
            pid1 = collector.worker_pid
            elements2, _meta2 = await collector.collect(screen_size=(1920, 1080))
            assert collector.worker_pid == pid1
            assert len(elements2) == 1
        finally:
            await collector.close()
        assert collector._proc is None

    asyncio.run(scenario())


def test_worker_over_limit_line_is_structured_error_and_killed(tmp_path: Path):
    # [SLOW-REAL] Still-over-limit line -> structured worker_stream_error, killed.
    script = _serve_script(
        tmp_path,
        "import json, sys\n"
        "big = 'x' * 9000000\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': big, 'value': None, 'text': None, 'actions': [], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0,0,800,600], 'atspi_path': [0,0,0]}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            records, payload, timed_out = await collector._call_worker("collect", {}, timeout_sec=5.0)
            assert timed_out is False
            assert records == []
            assert payload.get("error_code") == "worker_stream_error"
            assert "LimitOverrunError" in str(payload.get("stream_error") or "") or "ValueError" in str(
                payload.get("stream_error") or ""
            )
            assert collector._last_stream_error
            assert collector._proc is None
            assert collector.worker_pid is None
        finally:
            await collector.close()
        assert collector._proc is None

    asyncio.run(scenario())


def test_worker_eof_reaped_and_next_call_self_heals(tmp_path: Path):
    # [SLOW-REAL] EOF mid-request: reaped before _proc cleared, next call
    # respawns healed; zero-record EOF keeps legacy {} payload (r1+r20).
    state = tmp_path / "spawn_count.txt"
    script = _serve_script(
        tmp_path,
        "import json, sys\n"
        "state_path = sys.argv[1]\n"
        "try:\n"
        "    n = int(open(state_path).read())\n"
        "except Exception:\n"
        "    n = 0\n"
        "open(state_path, 'w').write(str(n + 1))\n"
        "for line in sys.stdin:\n"
        "    if n == 0:\n"
        "        sys.exit(3)  # first spawn dies mid-request without answering\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': 'Healed', 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0,0,800,600], 'atspi_path': [0,0,0]}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script), str(state)])
        try:
            proc1 = await collector._ensure_worker()
            assert proc1 is not None
            pid1 = proc1.pid
            records, payload, timed_out = await collector._call_worker("collect", {}, timeout_sec=2.0)
            assert records == [] and payload == {} and timed_out is False
            assert proc1.returncode is not None
            assert collector._proc is None
            assert collector.worker_pid is None
            records2, payload2, timed_out2 = await collector._call_worker("collect", {}, timeout_sec=2.0)
            assert timed_out2 is False
            assert payload2.get("ok") is True
            assert len(records2) == 1 and records2[0].get("name") == "Healed"
            assert collector.worker_pid is not None and collector.worker_pid != pid1
            assert proc1.returncode is not None
        finally:
            await collector.close()
        assert collector._proc is None

    asyncio.run(scenario())


def test_reap_worker_waits_before_clearing_proc():
    collector = atspi_mod.AtspiCollector()
    seen_during_wait: list[bool] = []

    class _FakeProc:
        pid = 999999
        returncode = None
        wait_calls = 0

        async def wait(self):
            self.wait_calls += 1
            seen_during_wait.append(collector._proc is self)
            self.returncode = 0
            return 0

        def kill(self):
            self.returncode = -9

    fake = _FakeProc()

    async def scenario():
        collector._proc = fake  # type: ignore[assignment]
        await collector._reap_worker(fake)
        assert fake.wait_calls >= 1
        assert seen_during_wait == [True]
        assert collector._proc is None

    asyncio.run(scenario())


def test_call_worker_cancel_kills_and_self_heals(tmp_path: Path):
    # [SLOW-REAL] Task cancellation kills the hung worker; next call heals (r7).
    state = tmp_path / "spawn_count.txt"
    script = _write_script(
        tmp_path,
        "import json, sys, time\n"
        f"state_path = {str(state)!r}\n"
        "try:\n"
        "    n = int(open(state_path).read())\n"
        "except Exception:\n"
        "    n = 0\n"
        "open(state_path, 'w').write(str(n + 1))\n"
        "for line in sys.stdin:\n"
        "    if n == 0:\n"
        "        time.sleep(30)  # first spawn hangs mid-request (frozen D-Bus)\n"
        "        continue\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    nm = 'Healed'\n"
        + _node_line("    ")
        + "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            task = asyncio.create_task(
                collector._call_worker("collect", {}, timeout_sec=10.0)
            )
            await asyncio.sleep(0.4)
            assert collector._proc is not None
            pid1 = collector._proc.pid
            task.cancel()
            cancelled = False
            try:
                await task
            except asyncio.CancelledError:
                cancelled = True
            assert cancelled, "cancellation must be re-raised unchanged"
            assert collector._proc is None
            assert collector.worker_pid is None
            _assert_pid_dead(pid1)
            records, payload, timed_out = await collector._call_worker(
                "collect", {}, timeout_sec=2.0
            )
            assert timed_out is False
            assert payload.get("ok") is True
            assert [r.get("name") for r in records] == ["Healed"]
            assert collector.worker_pid is not None and collector.worker_pid != pid1
        finally:
            await collector.close()
        assert collector._proc is None

    asyncio.run(scenario())


def _hang_script(tmp_path: Path, pidfile: Path) -> Path:
    return _write_script(
        tmp_path,
        "import os, time\n"
        f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        "time.sleep(30)\n",
        name="oneshot_hang.py",
    )


def test_one_shot_cancel_kills_child_and_reraises(tmp_path: Path):
    # [SLOW-REAL] Both one-shot transports: cancel -> child killed, error reraised (r10 x2).
    pidfile = tmp_path / "child.pid"
    script = _hang_script(tmp_path, pidfile)

    async def scenario():
        collector = atspi_mod.AtspiCollector()
        task = asyncio.create_task(
            collector._run_one_shot_stream(
                [sys.executable, str(script)], timeout_sec=30.0
            )
        )
        await asyncio.sleep(0.5)
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        task.cancel()
        cancelled = False
        try:
            await task
        except asyncio.CancelledError:
            cancelled = True
        assert cancelled, "cancellation must propagate unchanged, not a result dict"
        _assert_pid_dead(pid)

        collector2 = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(script)])
        task2 = asyncio.create_task(
            collector2._run_one_shot_worker(["--max-nodes=250"], timeout_sec=30.0)
        )
        await asyncio.sleep(0.5)
        pid2 = int(pidfile.read_text(encoding="utf-8").strip())
        task2.cancel()
        cancelled2 = False
        try:
            await task2
        except asyncio.CancelledError:
            cancelled2 = True
        assert cancelled2
        _assert_pid_dead(pid2)
        assert collector2._proc is None

    asyncio.run(scenario())


def test_one_shot_inflight_pids_register_and_unregister(tmp_path: Path):
    # [SLOW-REAL] (r23) `_inflight_one_shot_pids` (read by the daemon
    # subreaper): pid present while the one-shot child runs, gone after
    # EVERY exit — cancellation, normal EOF and timeout alike.
    pidfile = tmp_path / "inflight.pid"
    script = _hang_script(tmp_path, pidfile)

    async def scenario_cancel():
        collector = atspi_mod.AtspiCollector()
        assert collector._inflight_one_shot_pids == set()
        task = asyncio.create_task(
            collector._run_one_shot_stream(
                [sys.executable, str(script)], timeout_sec=30.0
            )
        )
        await asyncio.sleep(0.5)
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        assert pid in collector._inflight_one_shot_pids
        assert collector._inflight_one_shot_pids == {pid}
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert pid not in collector._inflight_one_shot_pids
        assert collector._inflight_one_shot_pids == set()
        _assert_pid_dead(pid)

    asyncio.run(scenario_cancel())

    async def scenario_normal_and_timeout():
        collector = atspi_mod.AtspiCollector()
        quick = _one_shot_meta_script(tmp_path)
        res = await collector._run_one_shot_stream(
            [sys.executable, str(quick)], timeout_sec=5.0
        )
        assert res["spawn_error"] is None and res["pid"] is not None
        assert res["pid"] not in collector._inflight_one_shot_pids
        assert collector._inflight_one_shot_pids == set()
        res2 = await collector._run_one_shot_stream(
            [sys.executable, str(script)], timeout_sec=0.4
        )
        assert res2["timed_out"] is True
        assert res2["pid"] not in collector._inflight_one_shot_pids
        assert collector._inflight_one_shot_pids == set()

    asyncio.run(scenario_normal_and_timeout())


def test_one_shot_normal_timeout_and_stream_paths(tmp_path: Path):
    # [SLOW-REAL] One-shot normal reap (action+worker), stream-error kill,
    # timeout keeps streamed partial, executor feeds stdin (r2 x4 merged).
    pidfile = tmp_path / "child.pid"
    script = _write_script(
        tmp_path,
        f"""
        import json, os, sys
        with open({str(pidfile)!r}, "w") as fh:
            fh.write(str(os.getpid()))
        if any(a.startswith("--action-path") for a in sys.argv):
            sys.stdout.write(json.dumps({{"kind": "done", "ok": True, "action_result": {{"ok": True, "actions": ["click"], "action_index": 0}}}}) + "\\n")
        else:
            for nm in ("W1", "W2"):
                sys.stdout.write(json.dumps({{"kind": "node", "role": "button", "raw_role": "push button", "name": nm, "value": None, "text": None, "actions": ["click"], "states": [], "bbox": [10, 10, 80, 30], "app_name": "Fake", "app_pid": 42, "frame_title": "Win", "frame_bbox": [0, 0, 800, 600], "atspi_path": [0, 0, 0]}}) + "\\n")
        sys.stdout.flush()
        """,
        name="oneshot_normal.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(script)])
        result = await collector._run_one_shot_action(
            ["--action-path=[0, 0, 0]", "--action-kind=invoke"], timeout_sec=5.0
        )
        assert result is not None and result["ok"] is True
        assert result["actions"] == ["click"] and result["action_index"] == 0
        _assert_pid_dead(int(pidfile.read_text(encoding="utf-8").strip()))
        assert collector._proc is None

        records, timed_out = await collector._run_one_shot_worker(["--max-nodes=250"], timeout_sec=5.0)
        assert timed_out is False
        assert [r.get("name") for r in records] == ["W1", "W2"]
        _assert_pid_dead(int(pidfile.read_text(encoding="utf-8").strip()))

    asyncio.run(scenario())

    # Stream-error (over-limit line) kills the sleeping child.
    pidfile2 = tmp_path / "child2.pid"
    script2 = _write_script(
        tmp_path,
        f"""
        import json, os, sys, time
        with open({str(pidfile2)!r}, "w") as fh:
            fh.write(str(os.getpid()))
        big = "x" * 9000000
        sys.stdout.write(json.dumps({{"kind": "node", "role": "button", "name": big}}) + "\\n")
        sys.stdout.flush()
        time.sleep(30)
        """,
        name="oneshot_big.py",
    )

    async def scenario2():
        collector = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(script2)])
        result = await collector._run_one_shot_action(
            ["--action-path=[0, 0, 0]", "--action-kind=invoke"], timeout_sec=5.0
        )
        assert result is not None
        assert result["ok"] is False
        assert result["error_code"] == "worker_stream_error"
        assert "LimitOverrunError" in str(result.get("stream_error") or "") or "ValueError" in str(
            result.get("stream_error") or ""
        )
        assert collector._last_stream_error
        assert collector._proc is None
        _assert_pid_dead(int(pidfile2.read_text(encoding="utf-8").strip()))

    asyncio.run(scenario2())

    # Timeout keeps the streamed partial and reaps.
    pidfile3 = tmp_path / "child3.pid"
    script3 = _write_script(
        tmp_path,
        f"""
        import json, os, sys, time
        with open({str(pidfile3)!r}, "w") as fh:
            fh.write(str(os.getpid()))
        for nm in ("T1", "T2"):
            sys.stdout.write(json.dumps({{"kind": "node", "role": "button", "name": nm, "value": None, "text": None, "actions": ["click"], "states": [], "bbox": [10, 10, 80, 30], "app_name": "Fake", "app_pid": 42, "frame_title": "Win", "frame_bbox": [0, 0, 800, 600], "atspi_path": [0, 0, 0]}}) + "\\n")
            sys.stdout.flush()
        time.sleep(30)
        """,
        name="oneshot_timeout.py",
    )

    async def scenario3():
        collector = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(script3)])
        records, timed_out = await collector._run_one_shot_worker(["--max-nodes=250"], timeout_sec=0.6)
        assert timed_out is True
        assert [r.get("name") for r in records] == ["T1", "T2"]
        _assert_pid_dead(int(pidfile3.read_text(encoding="utf-8").strip()))
        assert collector._proc is None

    asyncio.run(scenario3())

    # Stream executor feeds stdin and reaps on normal exit.
    script4 = _write_script(
        tmp_path,
        """
        import json, sys
        data = sys.stdin.read()
        sys.stdout.write(json.dumps({"kind": "node", "name": data.strip()}) + "\\n")
        sys.stdout.write(json.dumps({"kind": "done", "ok": True}) + "\\n")
        sys.stdout.flush()
        """,
        name="oneshot_stdin.py",
    )

    async def scenario4():
        collector = atspi_mod.AtspiCollector()
        res = await collector._run_one_shot_stream(
            [sys.executable, str(script4)], timeout_sec=5.0, input_bytes=b"Ping\n"
        )
        assert res["spawn_error"] is None and res["stream_error"] is None
        assert res["timed_out"] is False and res["returncode"] == 0
        assert [o.get("name") for o in res["objects"] if o.get("kind") == "node"] == ["Ping"]
        _assert_pid_dead(int(res["pid"]))

    asyncio.run(scenario4())


def test_collect_timeout_partial_and_fast_complete_paths(tmp_path: Path):
    # [SLOW-REAL] Timeout keeps streamed partial (flagged); fast complete
    # path stays non-partial with warm reuse (r2 x2 merged).
    pidfile = tmp_path / "serve.pid"
    script = _write_script(
        tmp_path,
        f"""
        import json, os, sys, time
        with open({str(pidfile)!r}, "w") as fh:
            fh.write(str(os.getpid()))
        for line in sys.stdin:
            req = json.loads(line)
            rid = req.get("id")
            for nm in ("P1", "P2", "P3"):
                sys.stdout.write(json.dumps({{"id": rid, "kind": "node", "role": "button", "raw_role": "push button", "name": nm, "value": None, "text": None, "actions": ["click"], "states": [], "bbox": [10, 10, 80, 30], "app_name": "Fake", "app_pid": 42, "frame_title": "Win", "frame_bbox": [0, 0, 800, 600], "atspi_path": [0, 0, 0]}}) + "\\n")
                sys.stdout.flush()
            time.sleep(30)
        """,
        name="collect_timeout.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(
            timeout_sec=0.6, worker_cmd=[sys.executable, str(script)]
        )
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert [e.name for e in elements] == ["P1", "P2", "P3"]
            assert meta["timed_out"] is True
            assert meta["partial"] is True
            assert meta["truncated"] is True
            assert meta["partial_count"] == 3
            assert meta["raw_count"] == 3
            assert collector._proc is None
            assert collector.worker_pid is None
            _assert_pid_dead(int(pidfile.read_text(encoding="utf-8").strip()))
        finally:
            await collector.close()

    asyncio.run(scenario())

    script2 = _write_script(
        tmp_path,
        """
        import json, sys
        for line in sys.stdin:
            req = json.loads(line)
            rid = req.get("id")
            for nm in ("Fast1", "Fast2"):
                sys.stdout.write(json.dumps({"id": rid, "kind": "node", "role": "button", "raw_role": "push button", "name": nm, "value": None, "text": None, "actions": ["click"], "states": [], "bbox": [10, 10, 80, 30], "app_name": "Fake", "app_pid": 42, "frame_title": "Win", "frame_bbox": [0, 0, 800, 600], "atspi_path": [0, 0, 0]}) + "\\n")
            sys.stdout.write(json.dumps({"id": rid, "kind": "done", "ok": True, "app_count": 1, "raw_count": 2, "truncated": False, "traversal_truncated": False, "visited_nodes": 7, "max_visited_nodes": 5000, "max_nodes": 250, "max_depth": 14, "max_raw_depth": 128, "raw_depth_capped": False, "eff_depth_capped": False, "raw_depth_pruned_count": 0, "eff_depth_pruned_count": 0, "records_capped": False, "visited_capped": False, "cycle_skipped": 0}) + "\\n")
            sys.stdout.flush()
        """,
        name="collect_fast.py",
    )

    async def scenario2():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script2)])
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert [e.name for e in elements] == ["Fast1", "Fast2"]
            assert meta["timed_out"] is False
            assert meta["partial"] is False
            assert meta["truncated"] is False
            assert meta["resident"] is True
            assert meta["worker_stream_error"] is None
            assert meta["error_code"] is None
            assert meta["visited_nodes"] == 7
            pid1 = collector.worker_pid
            elements2, _meta2 = await collector.collect(screen_size=(1920, 1080))
            assert collector.worker_pid == pid1
            assert [e.name for e in elements2] == ["Fast1", "Fast2"]
        finally:
            await collector.close()
        assert collector._proc is None

    asyncio.run(scenario2())


def test_collect_both_transports_stream_failure_surfaces(tmp_path: Path):
    # [SLOW-REAL] Neither transport's stream error may be silently dropped (r2).
    pidfile = tmp_path / "pids.txt"
    script = _write_script(
        tmp_path,
        f"""
        import json, os, sys, time
        with open({str(pidfile)!r}, "a") as fh:
            fh.write(str(os.getpid()) + "\\n")
        big = "x" * 9000000
        payload = json.dumps({{"kind": "node", "role": "button", "name": big}}) + "\\n"
        if any(a.startswith("--max-depth") for a in sys.argv):
            sys.stdout.write(payload)
            sys.stdout.flush()
            time.sleep(30)
        else:
            for line in sys.stdin:
                req = json.loads(line)
                rid = req.get("id")
                obj = {{"id": rid, "kind": "node", "role": "button", "raw_role": "push button", "name": big, "value": None, "text": None, "actions": [], "states": [], "bbox": [10, 10, 80, 30], "app_name": "Fake", "app_pid": 42, "frame_title": "Win", "frame_bbox": [0, 0, 800, 600], "atspi_path": [0, 0, 0]}}
                sys.stdout.write(json.dumps(obj) + "\\n")
                sys.stdout.flush()
                time.sleep(30)
        """,
        name="both_fail.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(
            timeout_sec=1.5,
            worker_cmd=[sys.executable, str(script)],
            one_shot_cmd=[sys.executable, str(script)],
        )
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert elements == []
            assert meta["worker_stream_error"]
            assert "LimitOverrunError" in str(meta["worker_stream_error"]) or "ValueError" in str(
                meta["worker_stream_error"]
            )
            assert meta["error_code"] == "worker_stream_error"
            assert meta["resident_stream_error"]
            assert meta["one_shot_stream_error"]
            assert collector._last_stream_error
            assert collector._proc is None
            pids = [int(x) for x in pidfile.read_text(encoding="utf-8").split() if x.strip()]
            assert len(pids) >= 2
            for pid in pids:
                _assert_pid_dead(pid)
        finally:
            await collector.close()

    asyncio.run(scenario())


_FD1_WORKER_SCRIPT = r'''
import os, sys, types

_FRAG = {"done": False}

class _States:
    VISIBLE = "visible"; SHOWING = "showing"; ENABLED = "enabled"
    SENSITIVE = "sensitive"; FOCUSED = "focused"; CHECKED = "checked"
    SELECTED = "selected"; EXPANDED = "expanded"

class _StateSet:
    def __init__(self, states): self._s = set(states)
    def contains(self, state): return state in self._s

class _Rect:
    def __init__(self, bbox): self.x, self.y, self.width, self.height = bbox

class _Comp:
    def __init__(self, bbox, frag=False): self._bbox = bbox; self._frag = frag
    def get_extents(self, _c):
        if self._frag and not _FRAG["done"]:
            _FRAG["done"] = True
            os.write(1, b"GLib-CRITICAL **: fragment-without-newline")
        return _Rect(self._bbox)

class _ActionIface:
    def __init__(self, names): self._n = list(names)
    def get_n_actions(self): return len(self._n)
    def get_action_name(self, i): return self._n[i]

class _FakeAcc:
    def __init__(self, role, name="", bbox=(0,0,10,10), children=(), pid=None, actions=(), frag=False):
        self._role, self._name, self._bbox = role, name, bbox
        self._children, self._pid = list(children), pid
        self._actions, self._frag = list(actions), frag
    def get_state_set(self): return _StateSet(("visible","showing","enabled","sensitive"))
    def get_role_name(self): return self._role
    def get_name(self): return self._name
    def get_component_iface(self): return _Comp(self._bbox, frag=self._frag)
    def get_text_iface(self): return None
    def get_action_iface(self): return _ActionIface(self._actions) if self._actions else None
    def get_value_iface(self): return None
    def get_child_count(self): return len(self._children)
    def get_child_at_index(self, i): return self._children[i] if 0 <= i < len(self._children) else None
    def get_process_id(self): return self._pid or 0

class _FakeAtspiMod:
    StateType = _States
    class CoordType: SCREEN = "screen"
    @staticmethod
    def get_desktop(_n): return _DESKTOP

_btn = _FakeAcc("push button", "FragBtn", bbox=(10,10,80,30), actions=["click"], frag=True)
_frame = _FakeAcc("frame", "Win", bbox=(0,0,800,600), children=[_btn])
_app = _FakeAcc("application", "App", children=[_frame], pid=42)
_DESKTOP = _FakeAcc("desktop", "", children=[_app])

gi = types.ModuleType("gi")
gi.require_version = lambda *a, **k: None
repo = types.ModuleType("gi.repository")
repo.Atspi = _FakeAtspiMod
gi.repository = repo
sys.modules["gi"] = gi
sys.modules["gi.repository"] = repo

from ghostdesk.sandbox.desktop import atspi as _mod
raise SystemExit(_mod._worker_main(["--serve"]))
'''


def test_worker_fragment_tolerance_matrix(tmp_path: Path, caplog):
    # [SLOW-REAL] Three fragment shapes (r12 merged): FD1-isolated fragment
    # keeps the RPC stream clean; a junk line on stdout is discarded,
    # counted and warned while done stays reachable; a fragment glued
    # onto the done line is recovered with the record preserved.
    logger = "ghostdesk.sandbox.desktop.atspi"
    windows = [
        {"id": 7, "pid": 42, "name": "Win",
         "content_rect_screen": {"x": 0, "y": 0, "width": 800, "height": 600}}
    ]
    script = _write_script(tmp_path, _FD1_WORKER_SCRIPT, name="fd1_worker.py")

    async def scenario_fd1():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            elements, meta = await collector.collect(
                sway_windows=windows, window_id=7, screen_size=(1920, 1080)
            )
            assert "FragBtn" in [e.name for e in elements]
            assert meta["error_code"] is None
            assert meta["worker_stream_error"] is None
            assert meta["worker_bad_line_count"] == 0
            assert meta["bad_line_count"] == 0
        finally:
            await collector.close()

    asyncio.run(scenario_fd1())

    node = _node_dict("GoodBtn")
    script2 = _write_script(
        tmp_path,
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    sys.stdout.write('C-LOG junk not json\\n')\n"
        f"    sys.stdout.write(json.dumps({node!r}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        name="badline_serve.py",
    )

    async def scenario_bad():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script2)])
        try:
            with caplog.at_level(logging.WARNING, logger=logger):
                records, payload, timed_out = await collector._call_worker(
                    "collect", {}, timeout_sec=2.0
                )
            assert timed_out is False
            assert [r.get("name") for r in records] == ["GoodBtn"]
            assert payload.get("ok") is True
            assert payload.get("bad_line_count") == 1
            assert payload.get("worker_bad_line_count") == 1
            assert str(payload.get("stream_error") or "").startswith("unparsable_worker_lines:")
            assert collector._last_stream_error == payload.get("stream_error")
            assert "unparsable line #1" in caplog.text
        finally:
            await collector.close()

    asyncio.run(scenario_bad())

    node = _node_dict("GluedBtn")
    script3 = _write_script(
        tmp_path,
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        f"    sys.stdout.write(json.dumps({node!r}) + '\\n')\n"
        "    sys.stdout.write('GLib-CRITICAL **: glued-fragment-no-newline')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        name="glued_serve.py",
    )

    async def scenario_glued():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script3)])
        try:
            with caplog.at_level(logging.WARNING, logger=logger):
                records, payload, timed_out = await collector._call_worker(
                    "collect", {}, timeout_sec=2.0
                )
            assert timed_out is False
            assert [r.get("name") for r in records] == ["GluedBtn"]
            assert payload.get("ok") is True
            assert payload.get("bad_line_count") == 1
            assert str(payload.get("stream_error") or "").startswith("unparsable_worker_lines:")
            assert "recovered-suffix" in caplog.text
        finally:
            await collector.close()

    asyncio.run(scenario_glued())


def test_one_shot_bad_line_counted_in_done_meta(tmp_path: Path, caplog):
    # [SLOW-REAL] One-shot transport counts bad lines into done meta (r12).
    node = _node_dict("OneShotBtn")
    node.pop("id", None)
    script = _write_script(
        tmp_path,
        "import json, sys\n"
        "sys.stdout.write('garbage-not-json\\n')\n"
        f"sys.stdout.write(json.dumps({node!r}) + '\\n')\n"
        "sys.stdout.write(json.dumps({'kind': 'done', 'ok': True, 'truncated': False, 'visited_nodes': 3}) + '\\n')\n"
        "sys.stdout.flush()\n",
        name="badline_oneshot.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(script)])
        with caplog.at_level(logging.WARNING, logger="ghostdesk.sandbox.desktop.atspi"):
            records, timed_out, done_meta = await collector._run_one_shot_worker_with_meta(
                ["--max-nodes=250"], timeout_sec=2.0
            )
        assert timed_out is False
        assert [r.get("name") for r in records] == ["OneShotBtn"]
        assert done_meta["bad_line_count"] == 1
        assert done_meta["worker_bad_line_count"] == 1
        assert str(done_meta.get("stream_error") or "").startswith("unparsable_worker_lines:")
        assert "unparsable line #1" in caplog.text

    asyncio.run(scenario())


def test_drain_timeout_kills_and_classifies(tmp_path: Path):
    # [SLOW-REAL] Drain timeout: bounded by budget, classified timed_out in
    # flag + payload, worker killed (r12+r17 duplicate merged; r12 kept).
    pidfile = tmp_path / "worker.pid"
    script = _write_script(
        tmp_path,
        "import os, time\n"
        f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        "time.sleep(30)  # never reads stdin: drain must not block forever\n",
        name="never_reads.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            t0 = time.monotonic()
            records, payload, timed_out = await collector._call_worker(
                "collect", {"blob": "x" * 2_000_000}, timeout_sec=0.3
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 2.5, f"drain blocked {elapsed:.2f}s despite 0.3s budget"
            assert records == []
            assert timed_out is True
            assert payload.get("error_code") == "worker_stream_error"
            assert payload.get("drain_timed_out") is True
            assert payload.get("timed_out") is True
            assert collector._proc is None
            _assert_pid_dead(int(pidfile.read_text(encoding="utf-8").strip()))
        finally:
            await collector.close()

    asyncio.run(scenario())


def _install_fake_gi(monkeypatch, desktop):
    gi = types.ModuleType("gi")
    gi.require_version = lambda *_a, **_k: None  # type: ignore[attr-defined]
    repo = types.ModuleType("gi.repository")

    class _FakeAtspiMod:
        StateType = _FakeAtspi.StateType
        CoordType = _FakeAtspi.CoordType

        @staticmethod
        def get_desktop(_n):
            return desktop

    repo.Atspi = _FakeAtspiMod  # type: ignore[attr-defined]
    gi.repository = repo  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "gi", gi)
    monkeypatch.setitem(sys.modules, "gi.repository", repo)


def _one_shot_meta_script(tmp_path: Path) -> Path:
    return _write_script(
        tmp_path,
        "import json, sys\n"
        "sys.stdout.write(json.dumps({'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': 'Btn', 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 0]}) + '\\n')\n"
        "sys.stdout.write(json.dumps({'kind': 'done', 'ok': True, 'truncated': True, 'traversal_truncated': True, 'child_truncated': True, 'child_truncated_count': 4, 'child_capped': True, 'max_children_per_node': 96, 'visited_nodes': 123, 'max_visited_nodes': 5000, 'raw_depth_capped': True, 'raw_depth_pruned_count': 2, 'eff_depth_capped': False, 'records_capped': False, 'visited_capped': False, 'frame_title_missing': False}) + '\\n')\n"
        "sys.stdout.flush()\n",
        name="oneshot_meta.py",
    )


def test_worker_main_and_one_shot_done_meta(monkeypatch, capsys, tmp_path: Path):
    # (r10 x3 merged) The one-shot worker_main emits traversal meta in done;
    # _run_one_shot_worker_with_meta returns it; collect's one-shot fallback
    # merges it identically. Also: serve extract_text streams nodes before
    # done and done carries no text_payload (wire contract).
    buttons = [_btn(f"B{i}") for i in range(100)]
    container = _FakeAcc("panel", "List", bbox=(0, 0, 1200, 900), children=buttons)
    _install_fake_gi(monkeypatch, _wrap([container]))
    rc = atspi_mod._worker_main(["--worker", "--max-nodes=250"])
    assert rc == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.strip()]
    assert sum(1 for x in lines if x.get("kind") == "node") == 97  # frame + 96 buttons
    done = [x for x in lines if x.get("kind") == "done"]
    assert len(done) == 1 and done[0].get("ok") is True
    assert done[0]["truncated"] is True
    assert done[0]["child_truncated"] is True
    assert done[0]["child_truncated_count"] == 4
    assert done[0]["max_children_per_node"] == 96
    assert done[0]["visited_nodes"] is not None

    # Serve extract_text: streamed nodes first, done last, no payload.
    tb = _FakeAcc("text", "", bbox=(10, 10, 300, 30), text="StreamedAlpha")
    lbl = _FakeAcc("label", "", bbox=(10, 50, 300, 30), text="StreamedBeta")
    _install_fake_gi(monkeypatch, _wrap([tb, lbl]))
    req = {
        "id": 7,
        "op": "extract_text",
        "args": {"offset": 0, "max_chars": 6000, "max_depth": 64, "max_nodes": 1000},
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(req) + "\n"))
    rc = atspi_mod._worker_main(["--serve"])
    assert rc == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.strip()]
    kinds = [x.get("kind") for x in lines]
    assert kinds[-1] == "done"
    assert "node" in kinds[:-1]
    streamed_texts = [x.get("text") for x in lines if x.get("kind") == "node" and x.get("text")]
    assert "StreamedAlpha" in streamed_texts
    assert "StreamedBeta" in streamed_texts
    assert "text_payload" not in lines[-1]
    # (r23) The serve extract_text `done` frame carries the traversal
    # meta flattened (same口径 as collect's done), so the parent can
    # tell a clean empty window from a failed RPC.
    assert lines[-1]["truncated"] is False
    assert lines[-1]["traversal_truncated"] is False
    assert lines[-1]["visited_nodes"] >= 1
    assert lines[-1]["raw_count"] == sum(1 for x in lines if x.get("kind") == "node")
    assert "app_count" in lines[-1] and "max_children_per_node" in lines[-1]
    assembled = atspi_mod.text_segments_from_accessible(
        [x for x in lines if x.get("kind") == "node"]
    )
    assert "StreamedAlpha" in assembled["text"]
    assert "StreamedBeta" in assembled["text"]

    # One-shot with-meta + collect fallback merge (real subprocess).
    script = _one_shot_meta_script(tmp_path)

    async def scenario():
        collector = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(script)])
        records, timed_out, done_meta = await collector._run_one_shot_worker_with_meta(
            ["--max-nodes=250"], timeout_sec=5.0
        )
        assert timed_out is False
        assert [r.get("name") for r in records] == ["Btn"]
        assert done_meta["truncated"] is True
        assert done_meta["child_truncated_count"] == 4
        assert done_meta["visited_nodes"] == 123
        records2, timed_out2 = await collector._run_one_shot_worker(
            ["--max-nodes=250"], timeout_sec=5.0
        )
        assert timed_out2 is False and [r.get("name") for r in records2] == ["Btn"]

    asyncio.run(scenario())

    resident = _write_script(
        tmp_path,
        "import sys\nfor line in sys.stdin:\n    sys.exit(3)  # EOF, no done -> collect falls back\n",
        name="resident_eof.py",
    )

    async def scenario2():
        collector = atspi_mod.AtspiCollector(
            worker_cmd=[sys.executable, str(resident)],
            one_shot_cmd=[sys.executable, str(script)],
        )
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert [e.name for e in elements] == ["Btn"]
            assert meta["truncated"] is True
            assert meta["traversal_truncated"] is True
            assert meta["child_truncated"] is True
            assert meta["child_capped"] is True
            assert meta["child_truncated_count"] == 4
            assert meta["max_children_per_node"] == 96
            assert meta["visited_nodes"] == 123
            assert meta["raw_depth_capped"] is True
            assert meta["raw_depth_pruned_count"] == 2
            assert meta["partial"] is False
            assert meta["timed_out"] is False
        finally:
            await collector.close()

    asyncio.run(scenario2())


def test_extract_text_timeout_partial_no_collect_fallback(tmp_path: Path):
    # [SLOW-REAL] (r7+r10 merged) Timeout: streamed partial kept, honest
    # timeout meta, and NO second collect traversal is issued.
    ops_path = tmp_path / "ops.txt"
    script = _write_script(
        tmp_path,
        "import json, sys, time\n"
        f"ops_path = {str(ops_path)!r}\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    op = req.get('op')\n"
        "    with open(ops_path, 'a') as fh:\n"
        "        fh.write(str(op) + '\\n')\n"
        "    if op == 'extract_text':\n"
        "        sys.stdout.write(json.dumps({'id': rid, 'kind': 'node', 'role': 'textbox', 'raw_role': 'text', 'name': 'Partial line', 'value': None, 'text': 'Partial line', 'text_truncated': False, 'actions': [], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 0]}) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "        time.sleep(30)  # frozen window: RPC hits the hard timeout\n"
        "    elif op == 'collect':\n"
        "        nm = 'CollectedFallback'\n"
        + _node_line("        ")
        + "        sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "        sys.stdout.flush()\n",
        name="extract_timeout_ops.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(
            timeout_sec=0.5, worker_cmd=[sys.executable, str(script)]
        )
        try:
            out = await collector.extract_text()
            assert out["timed_out"] is True
            assert out["partial"] is True
            assert out["truncated"] is True
            assert out["error_code"] == "atspi_worker_timeout"
            assert "Partial line" in out["text"]
            assert out["total_chars"] > 0
            ops = [ln.strip() for ln in ops_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            assert ops == ["extract_text"]
            assert collector._proc is None
        finally:
            await collector.close()

    asyncio.run(scenario())

    script2 = _write_script(
        tmp_path,
        "import json, sys, time\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    for seg in ('AlphaSeg', 'BetaSeg'):\n"
        "        sys.stdout.write(json.dumps({'id': rid, 'kind': 'node', 'role': 'textbox', 'raw_role': 'text', 'name': seg, 'value': None, 'text': seg, 'text_truncated': False, 'actions': [], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 0]}) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "    time.sleep(30)  # frozen window: RPC hits the hard timeout\n",
        name="extract_timeout_partial.py",
    )

    async def scenario2():
        collector = atspi_mod.AtspiCollector(
            timeout_sec=0.5, worker_cmd=[sys.executable, str(script2)]
        )
        try:
            out = await collector.extract_text()
            assert out["timed_out"] is True
            assert out["partial"] is True
            assert out["truncated"] is True
            assert out["error_code"] == "atspi_worker_timeout"
            assert "AlphaSeg" in out["text"]
            assert "BetaSeg" in out["text"]
            assert out["total_chars"] == len("AlphaSeg\nBetaSeg")
            assert collector._proc is None
        finally:
            await collector.close()

    asyncio.run(scenario2())


class _LaunchSway:
    def resolve_wayland_display(self):
        return "wayland-test"

    def resolve_swaysock(self):
        return None

    def resolve_xwayland_display(self):
        return ":99"


class _SlowSway:
    """Sway double whose XWayland resolver does a slow sync probe (r20)."""

    def __init__(self):
        self.resolve_threads: list[int] = []

    def resolve_wayland_display(self):
        return "wayland-test"

    def resolve_swaysock(self):
        return None

    def resolve_xwayland_display(self):
        self.resolve_threads.append(threading.get_ident())
        time.sleep(0.3)  # stand-in for /proc scan + socket probe
        return ":99"


class _FakeLaunchProc:
    def __init__(self, pid, returncode=None):
        self.pid = pid
        self.returncode = returncode
        self.wait_calls = 0
        self.kill_calls = 0

    def poll(self):
        return self.returncode

    def kill(self):
        self.kill_calls += 1

    async def wait(self):
        self.wait_calls += 1
        if self.returncode is None:
            self.returncode = -9 if self.kill_calls else 0
        return self.returncode


def test_launcher_cleanup_idempotent_and_killpg_guard(monkeypatch):
    # (r10+r20 merged) cleanup_all: exited child waited-not-killed, running
    # child killed+waited, tables cleared, second call a no-op; and an
    # already-exited proc never receives killpg (PID-reuse guard).
    async def scenario():
        launcher = launcher_mod.DesktopAppLauncher(sway=_LaunchSway())
        exited = _FakeLaunchProc(424242, returncode=0)
        running = _FakeLaunchProc(515151, returncode=None)
        launcher._spawned_procs.extend([exited, running])
        launcher.spawned_pids.extend([exited.pid, running.pid])
        await launcher.cleanup_all()
        assert exited.wait_calls >= 1
        assert exited.kill_calls == 0
        assert exited.returncode == 0
        assert running.kill_calls >= 1
        assert running.wait_calls >= 1
        assert running.returncode is not None
        assert launcher._spawned_procs == []
        assert launcher.spawned_pids == []
        waits = (exited.wait_calls, running.wait_calls)
        kills = (exited.kill_calls, running.kill_calls)
        await launcher.cleanup_all()
        assert (exited.wait_calls, running.wait_calls) == waits
        assert (exited.kill_calls, running.kill_calls) == kills
        assert launcher._spawned_procs == [] and launcher.spawned_pids == []

    asyncio.run(scenario())

    killpg_calls: list[tuple[int, int]] = []
    kill_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killpg_calls.append((pid, sig)))
    monkeypatch.setattr(os, "kill", lambda pid, sig: kill_calls.append((pid, sig)))

    async def scenario2():
        launcher = launcher_mod.DesktopAppLauncher(sway=_SlowSway())
        exited = _FakeLaunchProc(424242, returncode=0)  # poll() -> 0: PID may be reused
        running = _FakeLaunchProc(515151, returncode=None)  # poll() -> None: alive
        launcher._spawned_procs.extend([exited, running])
        launcher.spawned_pids.extend([exited.pid, running.pid])
        await launcher.cleanup_all()
        assert launcher._spawned_procs == [] and launcher.spawned_pids == []
        return (exited, running)

    exited, running = asyncio.run(scenario2())
    exited_pid_signals = [c for c in killpg_calls + kill_calls if c[0] == exited.pid]
    running_pid_signals = [c for c in killpg_calls + kill_calls if c[0] == running.pid]
    assert exited_pid_signals == []
    assert exited.kill_calls == 0
    assert exited.wait_calls >= 1
    assert len(running_pid_signals) >= 2
    assert {c[0] for c in killpg_calls} == {running.pid}
    assert running.kill_calls >= 1
    assert running.wait_calls >= 1
    assert running.returncode is not None


def test_launcher_launch_reaps_exited_child_fake_and_real(tmp_path: Path, monkeypatch):
    # (r10 merged) Next launch reaps the previously-exited child — proven
    # with a fake exec and with real /bin/true + sleeper processes.
    async def fake_exec(*_args, **_kwargs):
        return _FakeLaunchProc(606060, returncode=None)

    async def scenario_fake():
        launcher = launcher_mod.DesktopAppLauncher(sway=_LaunchSway())
        exited = _FakeLaunchProc(424242, returncode=0)
        launcher._spawned_procs.append(exited)
        launcher.spawned_pids.append(exited.pid)
        result = await launcher.launch(
            argv=["fake-app"], app_type="wayland", cwd=str(tmp_path)
        )
        assert result["ok"] is True
        assert result["pid"] == 606060
        assert exited.wait_calls >= 1
        assert exited.pid not in launcher.spawned_pids
        assert [p.pid for p in launcher._spawned_procs] == [606060]
        assert launcher.spawned_pids == [606060]

    # Fake exec must not leak into the real-process scenario below.
    with monkeypatch.context() as m:
        m.setattr(atspi_mod.asyncio, "create_subprocess_exec", fake_exec)
        asyncio.run(scenario_fake())

    true_bin = shutil.which("true") or "/bin/true"

    async def scenario_real():
        launcher = launcher_mod.DesktopAppLauncher(sway=_LaunchSway())
        r1 = await launcher.launch(argv=[true_bin], app_type="wayland", cwd=str(tmp_path))
        assert r1["ok"] is True
        pid1 = r1["pid"]
        proc1 = launcher._spawned_procs[0]
        await asyncio.sleep(0.3)  # let /bin/true exit on its own
        r2 = await launcher.launch(
            argv=[sys.executable, "-c", "import time; time.sleep(30)"],
            app_type="wayland",
            cwd=str(tmp_path),
        )
        assert r2["ok"] is True
        pid2 = r2["pid"]
        assert proc1.returncode is not None
        assert pid1 not in launcher.spawned_pids
        assert [p.pid for p in launcher._spawned_procs] == [pid2]
        _assert_pid_dead(pid1)
        await launcher.cleanup_all()
        assert launcher._spawned_procs == [] and launcher.spawned_pids == []
        _assert_pid_dead(pid2)
        await launcher.cleanup_all()
        assert launcher._spawned_procs == [] and launcher.spawned_pids == []

    asyncio.run(scenario_real())


def test_launch_sync_spec_runs_off_event_loop(monkeypatch, tmp_path: Path):
    # (r20) The sync display-probe scan runs on a worker thread, never the
    # loop thread, and the loop keeps ticking through it.
    async def fake_exec(*_args, **_kwargs):
        return _FakeLaunchProc(606060, returncode=None)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    async def scenario():
        sway = _SlowSway()
        launcher = launcher_mod.DesktopAppLauncher(sway=sway)
        loop_thread = threading.get_ident()
        task = asyncio.create_task(
            launcher.launch(argv=["fake-app"], app_type="auto", cwd=str(tmp_path))
        )
        ticks = 0
        while not task.done():
            await asyncio.sleep(0.02)
            ticks += 1
        result = await asyncio.wait_for(task, timeout=5)
        return (sway, loop_thread, ticks, result)

    sway, loop_thread, ticks, result = asyncio.run(scenario())
    assert result["ok"] is True
    assert result["pid"] == 606060
    assert sway.resolve_threads
    assert all(t != loop_thread for t in sway.resolve_threads)
    assert ticks >= 5


# ---------------------------------------------------------------------------
# 8. 共享预算账本：resident -> one-shot 只能拿到剩余预算（r17/r18/r19/r20 合并）
#    stub 级、无真子进程；秒表断言是预算口径本身（plan 2.3.1：单次 1.5s 硬超时
#    不得叠加成多倍），非自证计数。
# ---------------------------------------------------------------------------


def test_collect_shared_budget_matrix():
    # (r17 x3 merged sequential) remaining-only fallback / exhausted skip /
    # fast path unchanged.
    seen: dict[str, float] = {}

    async def scenario_remaining():
        collector = atspi_mod.AtspiCollector(timeout_sec=0.8)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen["resident_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.12)
                return (
                    [],
                    {
                        "id": 1,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_stream_error",
                        "stream_error": "resident-boom",
                    },
                    False,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                seen["one_shot_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.05)
                return ([_node("FallbackBtn")], False, {"visited_nodes": 1})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_one_shot  # type: ignore[method-assign]
            t0 = time.monotonic()
            els, meta = await collector.collect(screen_size=(1920, 1080))
            elapsed = time.monotonic() - t0
            assert [e.name for e in els] == ["FallbackBtn"]
            assert meta["resident_stream_error"] == "resident-boom"
            assert meta["one_shot_stream_error"] is None
            assert seen["resident_timeout"] <= 0.8
            assert 0.2 <= seen["one_shot_timeout"] <= 0.8
            assert seen["one_shot_timeout"] < seen["resident_timeout"]
            assert elapsed < 0.8 + 0.3
        finally:
            await collector.close()

    asyncio.run(scenario_remaining())

    calls = {"one_shot": 0}

    async def scenario_exhausted():
        collector = atspi_mod.AtspiCollector(timeout_sec=0.35)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                await asyncio.sleep(0.28)
                return (
                    [],
                    {
                        "id": 1,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_stream_error",
                        "stream_error": "drain-boom",
                        "drain_timed_out": True,
                        "timed_out": True,
                    },
                    False,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                calls["one_shot"] += 1
                return ([_node("ShouldNotRun")], False, {})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_one_shot  # type: ignore[method-assign]
            t0 = time.monotonic()
            els, meta = await collector.collect(screen_size=(1920, 1080))
            elapsed = time.monotonic() - t0
            assert calls["one_shot"] == 0  # <0.2s left: no second traversal
            assert els == []
            assert meta["timed_out"] is True
            assert meta["partial"] is True
            assert meta["resident_stream_error"] == "drain-boom"
            assert meta["worker_stream_error"] == "drain-boom"
            assert meta["error_code"] == "worker_stream_error"
            assert elapsed < 0.35 + 0.3
        finally:
            await collector.close()

    asyncio.run(scenario_exhausted())

    async def scenario_fast():
        collector = atspi_mod.AtspiCollector()
        try:
            async def fake_worker(op, args, timeout_sec=None):
                assert timeout_sec is not None and timeout_sec <= 1.5
                return (
                    [_node("FastBtn")],
                    {"kind": "done", "ok": True, "visited_nodes": 2},
                    False,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                raise AssertionError("fast path must not fall back to one-shot")

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_one_shot  # type: ignore[method-assign]
            els, meta = await collector.collect(screen_size=(1920, 1080))
            assert [e.name for e in els] == ["FastBtn"]
            assert meta["timed_out"] is False
            assert meta["partial"] is False
            assert meta["resident"] is True
            assert meta["error_code"] is None
            assert meta["worker_stream_error"] is None
        finally:
            await collector.close()

    asyncio.run(scenario_fast())


def test_extract_text_shared_deadline_and_fallback_rules():
    # (r17 x3 + r7-stub merged) Three segments share one deadline; a drain
    # timeout never falls back to collect; a non-timeout empty resident
    # result does fall back.
    seen: dict[str, float] = {}

    async def scenario_deadline():
        collector = atspi_mod.AtspiCollector(timeout_sec=1.2)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                if op == "extract_text":
                    seen["rpc_timeout"] = float(timeout_sec)
                    await asyncio.sleep(0.2)
                    return (
                        [],
                        {"error_code": "worker_stream_error", "stream_error": "rpc-boom"},
                        False,
                    )
                seen["collect_resident_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.2)
                return (
                    [],
                    {"error_code": "worker_stream_error", "stream_error": "collect-boom"},
                    False,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                seen["one_shot_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.1)
                return ([_text_node("SegText")], False, {"visited_nodes": 3})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_one_shot  # type: ignore[method-assign]
            t0 = time.monotonic()
            out = await collector.extract_text()
            elapsed = time.monotonic() - t0
            assert "SegText" in out["text"]
            assert out["source"] == "atspi_text_fallback"
            assert seen["rpc_timeout"] <= 1.2
            assert seen["rpc_timeout"] > seen["collect_resident_timeout"]
            assert seen["collect_resident_timeout"] > seen["one_shot_timeout"]
            assert seen["one_shot_timeout"] >= 0.2
            assert elapsed < 1.2 + 0.3
        finally:
            await collector.close()

    asyncio.run(scenario_deadline())

    calls = {"collect": 0}

    async def scenario_drain():
        collector = atspi_mod.AtspiCollector(timeout_sec=0.9)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                return (
                    [_text_node("PartialDrain")],
                    {
                        "error_code": "worker_stream_error",
                        "stream_error": "TimeoutError: drain",
                        "drain_timed_out": True,
                        "timed_out": True,
                    },
                    False,
                )

            async def fake_collect(**kwargs):
                calls["collect"] += 1
                raise AssertionError("drain timeout must not fall back to collect")

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector.collect = fake_collect  # type: ignore[method-assign]
            out = await collector.extract_text()
            assert calls["collect"] == 0
            assert out["timed_out"] is True
            assert out["partial"] is True
            assert out["error_code"] == "atspi_worker_timeout"
            assert "PartialDrain" in out["text"]
        finally:
            await collector.close()

    asyncio.run(scenario_drain())

    # Non-timeout empty resident -> collect fallback (r7 stub version).
    collector = atspi_mod.AtspiCollector()
    el = UIElement(
        ref="",
        source="atspi",
        role="textbox",
        name="FB",
        value=None,
        states=[],
        bbox_screen=[0, 0, 100, 20],
        center=[50, 10],
        backend_handle={"text": "FallbackSeg", "text_truncated": False},
    )
    fb_calls: list[str] = []

    async def _fake_call_worker(op, args, timeout_sec=None):
        fb_calls.append(op)
        return ([], {}, False)

    async def _fake_collect(**kwargs):
        fb_calls.append("collect")
        return ([el], {"timed_out": False, "text_truncated": False})

    async def scenario_fb():
        collector._call_worker = _fake_call_worker  # type: ignore[method-assign]
        collector.collect = _fake_collect  # type: ignore[method-assign]
        out = await collector.extract_text()
        assert fb_calls == ["extract_text", "collect"]
        assert out["timed_out"] is False
        assert out["source"] == "atspi_text_fallback"
        assert "FallbackSeg" in out["text"]

    asyncio.run(scenario_fb())


def _sentinel_payload(text):
    return {
        "text": text,
        "total_chars": len(text),
        "offset": 0,
        "next_offset": None,
        "truncated": False,
        "segment_count": 1,
        "text_truncated": False,
        "node_text_truncated": False,
        "source": "atspi_text",
    }


def test_extract_text_payload_assembly_semantics():
    # (r17 x2 merged; assembly-count wrapper dropped — output equality is
    # the contract) Records present -> payload ignored; records absent ->
    # legacy payload still honored.
    async def scenario_records_first():
        collector = atspi_mod.AtspiCollector()
        try:
            records = [_text_node("FromRecords")]

            async def fake_worker(op, args, timeout_sec=None):
                return (
                    records,
                    {
                        "kind": "done",
                        "ok": True,
                        "text_payload": _sentinel_payload("FromPayload"),
                    },
                    False,
                )

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            out = await collector.extract_text()
            assert out["text"] == "FromRecords"
            assert out["total_chars"] == len("FromRecords")
            assert out["segment_count"] == 1
            assert out["source"] == "atspi_text"
            assert out["timed_out"] is False
            expect = atspi_mod._text_segments_from_accessible(records)
            assert out["text"] == expect["text"]
            assert out["total_chars"] == expect["total_chars"]
        finally:
            await collector.close()

    asyncio.run(scenario_records_first())

    async def scenario_payload_only():
        collector = atspi_mod.AtspiCollector()
        try:
            async def fake_worker(op, args, timeout_sec=None):
                return (
                    [],
                    {
                        "kind": "done",
                        "ok": True,
                        "text_payload": _sentinel_payload("FromPayloadOnly"),
                    },
                    False,
                )

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            out = await collector.extract_text()
            assert out["text"] == "FromPayloadOnly"
            assert out["source"] == "atspi_text"
        finally:
            await collector.close()

    asyncio.run(scenario_payload_only())


def test_extract_text_clean_empty_done_meta_no_collect_fallback():
    # (r23) A cleanly completed extract_text RPC (`done` ok + traversal
    # meta, 0 records) is a legitimate EMPTY window: direct empty
    # result, collect() NOT invoked, done-meta truncation passed
    # through. A bare legacy done without meta keys keeps the old
    # collect fallback.
    clean_meta = {
        "id": 1,
        "kind": "done",
        "ok": True,
        "app_count": 1,
        "raw_count": 0,
        "truncated": True,
        "traversal_truncated": True,
        "text_truncated": True,
        "node_text_truncated": True,
        "visited_nodes": 0,
        "records_capped": True,
        "child_truncated_count": 0,
    }

    async def scenario_clean():
        collector = atspi_mod.AtspiCollector()
        try:
            calls = {"collect": 0}

            async def fake_worker(op, args, timeout_sec=None):
                assert op == "extract_text"
                return ([], dict(clean_meta), False)

            async def fake_collect(**kwargs):
                calls["collect"] += 1
                raise AssertionError("clean empty RPC must not fall back to collect")

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector.collect = fake_collect  # type: ignore[method-assign]
            out = await collector.extract_text()
            assert calls["collect"] == 0
            assert out["text"] == ""
            assert out["total_chars"] == 0
            assert out["segment_count"] == 0
            assert out["truncated"] is True
            assert out["text_truncated"] is True
            assert out["node_text_truncated"] is True
            assert out["timed_out"] is False
            assert out["source"] == "atspi_text"
            assert "partial" not in out
        finally:
            await collector.close()

    asyncio.run(scenario_clean())

    async def scenario_clean_untruncated():
        collector = atspi_mod.AtspiCollector()
        try:
            meta = {**clean_meta, "truncated": False, "traversal_truncated": False,
                    "text_truncated": False, "node_text_truncated": False,
                    "records_capped": False}

            async def fake_worker(op, args, timeout_sec=None):
                return ([], meta, False)

            async def fake_collect(**kwargs):
                raise AssertionError("clean empty RPC must not fall back to collect")

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector.collect = fake_collect  # type: ignore[method-assign]
            out = await collector.extract_text()
            assert out["text"] == "" and out["total_chars"] == 0
            assert out["truncated"] is False
            assert out["text_truncated"] is False
            assert out["source"] == "atspi_text"
        finally:
            await collector.close()

    asyncio.run(scenario_clean_untruncated())

    async def scenario_bare_done_falls_back():
        collector = atspi_mod.AtspiCollector()
        try:
            calls = {"collect": 0}

            async def fake_worker(op, args, timeout_sec=None):
                # Legacy bare done: ok but NO meta keys -> not clean.
                return ([], {"id": 1, "kind": "done", "ok": True}, False)

            async def fake_collect(**kwargs):
                calls["collect"] += 1
                return ([_text_node("FallbackSeg")], {"timed_out": False, "text_truncated": False})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector.collect = fake_collect  # type: ignore[method-assign]
            out = await collector.extract_text()
            assert calls["collect"] == 1
            assert out["source"] == "atspi_text_fallback"
            assert "FallbackSeg" in out["text"]
        finally:
            await collector.close()

    asyncio.run(scenario_bare_done_falls_back())


@pytest.mark.parametrize(
    "total_budget,resident_sleep",
    [(0.9, 0.3), (0.6, 0.2)],
    ids=["total-0.9s", "total-0.6s"],
)
def test_perform_action_drain_timeout_falls_back_within_total_budget(total_budget, resident_sleep):
    # (r18 parametrized, kept) Drain-timeout resident -> one-shot on the
    # remainder only; success honestly sourced, no timeout leak.
    seen: dict = {}

    async def scenario():
        collector = atspi_mod.AtspiCollector(timeout_sec=1.5)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen["op"] = op
                seen["resident_timeout"] = float(timeout_sec)
                await asyncio.sleep(resident_sleep)
                return (
                    [],
                    {
                        "id": 1,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_stream_error",
                        "stream_error": "TimeoutError: drain",
                        "drain_timed_out": True,
                        "timed_out": True,
                    },
                    True,
                )

            async def fake_one_shot_action(worker_args, timeout_sec=None):
                seen["one_shot_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.05)
                return {"ok": True, "actions": [], "action_name": "click"}

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_action = fake_one_shot_action  # type: ignore[method-assign]
            t0 = time.monotonic()
            result = await collector.perform_action(
                [0, 0, 1], action="invoke", timeout_sec=total_budget
            )
            elapsed = time.monotonic() - t0
            assert seen["op"] == "invoke"
            assert result["ok"] is True
            assert result["source"] == "one_shot_worker"
            assert result["timed_out"] is False
            assert result["snapshot_stale"] is True
            assert seen["resident_timeout"] <= total_budget
            assert seen["resident_timeout"] > total_budget - 0.1
            assert seen["one_shot_timeout"] >= atspi_mod.FALLBACK_MIN_REMAINING_SEC
            assert seen["one_shot_timeout"] < seen["resident_timeout"]
            assert seen["one_shot_timeout"] <= total_budget - resident_sleep + 0.1
            assert elapsed < total_budget + 0.3
        finally:
            await collector.close()

    asyncio.run(scenario())


def test_perform_action_budget_edge_matrix():
    # (r18 x4 merged sequential) Legacy drain payload (flag False) still
    # falls back; past-floor timeout skips one-shot; fast path never falls
    # back; a one-shot timeout keeps its own code/source classification.
    seen: dict = {}

    async def scenario_legacy():
        collector = atspi_mod.AtspiCollector(timeout_sec=0.8)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen["resident_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.25)
                return (
                    [],
                    {
                        "error_code": "worker_stream_error",
                        "stream_error": "TimeoutError: drain",
                        "drain_timed_out": True,
                        "timed_out": True,
                    },
                    False,
                )

            async def fake_one_shot_action(worker_args, timeout_sec=None):
                seen["one_shot_timeout"] = float(timeout_sec)
                return {"ok": True, "actions": [], "value": "-x"}

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_action = fake_one_shot_action  # type: ignore[method-assign]
            result = await collector.perform_action(
                [0, 0, 1], action="set_value", value="-x"
            )
            assert result["ok"] is True
            assert result["source"] == "one_shot_worker"
            assert seen["one_shot_timeout"] >= atspi_mod.FALLBACK_MIN_REMAINING_SEC
            assert seen["one_shot_timeout"] < seen["resident_timeout"] <= 0.8
        finally:
            await collector.close()

    asyncio.run(scenario_legacy())

    calls = {"one_shot": 0}

    async def scenario_floor():
        collector = atspi_mod.AtspiCollector(timeout_sec=0.35)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                await asyncio.sleep(0.28)  # leaves <0.2s of the 0.35s total
                return (
                    [],
                    {
                        "id": 1,
                        "kind": "done",
                        "ok": False,
                        "error_code": "atspi_worker_timeout",
                        "timed_out": True,
                        "partial": True,
                    },
                    True,
                )

            async def fake_one_shot_action(worker_args, timeout_sec=None):
                calls["one_shot"] += 1
                return {"ok": True, "actions": []}

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_action = fake_one_shot_action  # type: ignore[method-assign]
            t0 = time.monotonic()
            result = await collector.perform_action([0, 0, 1], action="invoke")
            elapsed = time.monotonic() - t0
            assert calls["one_shot"] == 0
            assert result["ok"] is False
            assert result["error_code"] == "atspi_worker_timeout"
            assert result["timed_out"] is True
            assert result["partial"] is True
            assert result["source"] == "resident_worker"
            assert elapsed < 0.35 + 0.3
        finally:
            await collector.close()

    asyncio.run(scenario_floor())

    calls2 = {"one_shot": 0}
    seen2: dict = {}

    async def scenario_fast():
        collector = atspi_mod.AtspiCollector()
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen2["resident_timeout"] = float(timeout_sec)
                return (
                    [],
                    {
                        "kind": "done",
                        "ok": True,
                        "action_result": {"ok": True, "actions": [], "action_name": "click"},
                    },
                    False,
                )

            async def fake_one_shot_action(worker_args, timeout_sec=None):
                calls2["one_shot"] += 1
                raise AssertionError("fast path must not fall back to one-shot")

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_action = fake_one_shot_action  # type: ignore[method-assign]
            result = await collector.perform_action(
                [0, 0, 1], action="invoke", timeout_sec=1.0
            )
            assert calls2["one_shot"] == 0
            assert result["ok"] is True
            assert result["source"] == "resident_worker"
            assert result["timed_out"] is False
            assert seen2["resident_timeout"] <= 1.0
        finally:
            await collector.close()

    asyncio.run(scenario_fast())

    seen3: dict = {}

    async def scenario_oneshot_timeout():
        collector = atspi_mod.AtspiCollector(timeout_sec=1.0)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen3["resident_timeout"] = float(timeout_sec)
                return ([], {"kind": "done", "ok": True}, False)

            async def fake_one_shot_action(worker_args, timeout_sec=None):
                seen3["one_shot_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.05)
                return {
                    "ok": False,
                    "error_code": "atspi_worker_timeout",
                    "error": "one-shot timed out",
                    "actions": [],
                    "timed_out": True,
                    "partial": True,
                    "truncated": True,
                }

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_action = fake_one_shot_action  # type: ignore[method-assign]
            result = await collector.perform_action([0, 0, 1], action="invoke")
            assert result["ok"] is False
            assert result["error_code"] == "atspi_worker_timeout"
            assert result["timed_out"] is True
            assert result["partial"] is True
            assert result["source"] == "one_shot_worker"
            assert seen3["one_shot_timeout"] >= atspi_mod.FALLBACK_MIN_REMAINING_SEC
            assert seen3["one_shot_timeout"] < seen3["resident_timeout"] <= 1.0
        finally:
            await collector.close()

    asyncio.run(scenario_oneshot_timeout())


def test_relocate_and_isolated_worker_shared_deadline():
    # (r18 x4 merged sequential) relocate's 0.75s is a TOTAL; isolated
    # worker: exhausted budget skips one-shot, records-free timeout falls
    # back with the remainder, partial records stand unreplaced.
    seen: dict = {}

    async def scenario_relocate():
        collector = atspi_mod.AtspiCollector()
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen["op"] = op
                seen["resident_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.25)
                return (
                    [],
                    {
                        "error_code": "worker_stream_error",
                        "stream_error": "resident-boom",
                    },
                    False,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                seen["one_shot_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.05)
                return ([_node("RelocatedBtn")], False)

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker = fake_one_shot  # type: ignore[method-assign]
            t0 = time.monotonic()
            bbox = await collector.relocate_element(
                {"atspi_path": [0, 0, 1]}, sway_windows=[]
            )
            elapsed = time.monotonic() - t0
            assert seen["op"] == "lookup"
            assert bbox == [10, 10, 80, 30]
            assert seen["resident_timeout"] <= 0.75
            assert seen["resident_timeout"] > 0.65
            assert seen["one_shot_timeout"] >= atspi_mod.FALLBACK_MIN_REMAINING_SEC
            assert seen["one_shot_timeout"] < seen["resident_timeout"]
            assert seen["one_shot_timeout"] <= 0.75 - 0.25 + 0.1
            assert elapsed < 0.75 + 0.3
        finally:
            await collector.close()

    asyncio.run(scenario_relocate())

    async def scenario_exhausted():
        collector = atspi_mod.AtspiCollector()
        calls = {"one_shot": 0}
        try:
            async def fake_worker(op, args, timeout_sec=None):
                await asyncio.sleep(0.28)
                return (
                    [],
                    {
                        "error_code": "worker_stream_error",
                        "stream_error": "TimeoutError: drain",
                        "drain_timed_out": True,
                        "timed_out": True,
                    },
                    True,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                calls["one_shot"] += 1
                return ([_node("ShouldNotRun")], False)

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker = fake_one_shot  # type: ignore[method-assign]
            t0 = time.monotonic()
            records, timed_out = await collector._run_isolated_worker(
                ["--lookup-path=[0, 0, 1]"], timeout_sec=0.35
            )
            elapsed = time.monotonic() - t0
            assert calls["one_shot"] == 0
            assert records == []
            assert timed_out is True
            assert elapsed < 0.35 + 0.3
        finally:
            await collector.close()

    asyncio.run(scenario_exhausted())

    async def scenario_records_free():
        collector = atspi_mod.AtspiCollector()
        seen2: dict = {}
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen2["resident_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.3)
                return (
                    [],
                    {"error_code": "atspi_worker_timeout", "timed_out": True},
                    True,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                seen2["one_shot_timeout"] = float(timeout_sec)
                return ([_node("FallbackNode")], False)

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker = fake_one_shot  # type: ignore[method-assign]
            records, timed_out = await collector._run_isolated_worker(
                ["--max-nodes=250"], timeout_sec=0.9
            )
            assert timed_out is False
            assert [r["name"] for r in records] == ["FallbackNode"]
            assert seen2["one_shot_timeout"] >= atspi_mod.FALLBACK_MIN_REMAINING_SEC
            assert seen2["one_shot_timeout"] < seen2["resident_timeout"] <= 0.9
        finally:
            await collector.close()

    asyncio.run(scenario_records_free())

    async def scenario_partial():
        collector = atspi_mod.AtspiCollector()
        calls = {"one_shot": 0}
        try:
            partial = [_node("PartialNode")]

            async def fake_worker(op, args, timeout_sec=None):
                await asyncio.sleep(0.1)
                return (
                    partial,
                    {"error_code": "atspi_worker_timeout", "timed_out": True},
                    True,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                calls["one_shot"] += 1
                return ([_node("ShouldNotRun")], False)

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker = fake_one_shot  # type: ignore[method-assign]
            records, timed_out = await collector._run_isolated_worker(
                ["--max-nodes=250"], timeout_sec=0.9
            )
            assert calls["one_shot"] == 0
            assert records == partial
            assert timed_out is True
        finally:
            await collector.close()

    asyncio.run(scenario_partial())


def test_with_meta_deadline_ledger():
    # (r19 x4 merged sequential) The with-meta entry receives the shared
    # deadline + remainder (never a fresh full budget), is skipped below
    # the floor, and its effective timeout is capped by the deadline.
    seen: dict = {}

    async def scenario_remaining():
        collector = atspi_mod.AtspiCollector()
        try:
            async def fake_worker(op, args, timeout_sec=None):
                seen["resident_timeout"] = float(timeout_sec)
                await asyncio.sleep(0.25)
                return (
                    [],
                    {"error_code": "worker_stream_error", "stream_error": "boom"},
                    False,
                )

            async def fake_with_meta(worker_args, timeout_sec=None, deadline=None):
                seen["one_shot_timeout"] = float(timeout_sec)
                seen["deadline"] = deadline
                if deadline is not None:
                    seen["remaining_at_entry"] = (
                        deadline - asyncio.get_running_loop().time()
                    )
                await asyncio.sleep(0.02)
                return ([_node("RelocatedBtn")], False, {"visited_nodes": 1})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_with_meta  # type: ignore[method-assign]
            records, timed_out = await collector._run_isolated_worker(
                ["--lookup-path=[0, 0, 1]"], timeout_sec=0.9
            )
            assert timed_out is False
            assert [r["name"] for r in records] == ["RelocatedBtn"]
            assert seen["resident_timeout"] <= 0.9
            assert seen["one_shot_timeout"] >= atspi_mod.FALLBACK_MIN_REMAINING_SEC
            assert seen["one_shot_timeout"] < seen["resident_timeout"]
            assert seen["one_shot_timeout"] <= 0.9 - 0.25 + 0.15
            assert seen["deadline"] is not None
            assert seen["one_shot_timeout"] <= seen["remaining_at_entry"] + 0.05
        finally:
            await collector.close()

    asyncio.run(scenario_remaining())

    async def scenario_skip_below_floor():
        collector = atspi_mod.AtspiCollector()
        calls = {"with_meta": 0}
        try:
            async def fake_worker(op, args, timeout_sec=None):
                await asyncio.sleep(0.28)
                return (
                    [],
                    {
                        "error_code": "worker_stream_error",
                        "stream_error": "TimeoutError: drain",
                        "drain_timed_out": True,
                        "timed_out": True,
                    },
                    True,
                )

            async def fake_with_meta(worker_args, timeout_sec=None, deadline=None):
                calls["with_meta"] += 1
                return ([_node("ShouldNotRun")], False, {})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_with_meta  # type: ignore[method-assign]
            records, timed_out = await collector._run_isolated_worker(
                ["--lookup-path=[0, 0, 1]"], timeout_sec=0.35
            )
            assert calls["with_meta"] == 0
            assert records == []
            assert timed_out is True
        finally:
            await collector.close()

    asyncio.run(scenario_skip_below_floor())

    async def scenario_no_spawn_below_floor():
        collector = atspi_mod.AtspiCollector()
        calls = {"stream": 0}
        try:
            async def fake_stream(cmd, timeout_sec=None, input_bytes=None):
                calls["stream"] += 1
                raise AssertionError("one-shot must not spawn below the floor")

            collector._run_one_shot_stream = fake_stream  # type: ignore[method-assign]
            loop = asyncio.get_running_loop()
            records, timed_out, meta = await collector._run_one_shot_worker_with_meta(
                ["--max-nodes=250"], timeout_sec=5.0, deadline=loop.time() + 0.1
            )
            assert calls["stream"] == 0
            assert records == []
            assert timed_out is True
            assert meta["timed_out"] is True
            assert meta["error_code"] == "atspi_worker_timeout"
        finally:
            await collector.close()

    asyncio.run(scenario_no_spawn_below_floor())

    async def scenario_caps_timeout():
        collector = atspi_mod.AtspiCollector()
        seen2: dict = {}
        try:
            async def fake_stream(cmd, timeout_sec=None, input_bytes=None):
                seen2["eff_timeout"] = float(timeout_sec)
                return {
                    "objects": [_node("Btn"), {"kind": "done", "ok": True, "visited_nodes": 7}],
                    "timed_out": False,
                    "stream_error": None,
                    "spawn_error": None,
                    "bad_line_count": 0,
                    "bad_line_error": None,
                }

            collector._run_one_shot_stream = fake_stream  # type: ignore[method-assign]
            collector._resolve_one_shot_cmd = lambda args, cmd_override=None: ["fake-cmd"]  # type: ignore[method-assign]
            loop = asyncio.get_running_loop()
            records, timed_out, meta = await collector._run_one_shot_worker_with_meta(
                ["--max-nodes=250"], timeout_sec=5.0, deadline=loop.time() + 0.5
            )
            assert 0.3 < seen2["eff_timeout"] <= 0.5 + 0.05
            assert timed_out is False
            assert [r["name"] for r in records] == ["Btn"]
            assert meta["visited_nodes"] == 7
        finally:
            await collector.close()

    asyncio.run(scenario_caps_timeout())


def _node_dict20(name: str, **extra) -> dict:
    rec = {
        "kind": "node",
        "role": "button",
        "raw_role": "push button",
        "name": name,
        "value": None,
        "text": None,
        "actions": ["click"],
        "states": [],
        "bbox": [10, 10, 80, 30],
        "app_name": "Fake",
        "app_pid": 42,
        "frame_title": "Win",
        "frame_bbox": [0, 0, 800, 600],
        "atspi_path": [0, 0, 1],
    }
    rec.update(extra)
    return rec


def _resident_eof_script(tmp_path: Path, names=("ResidA", "ResidB")) -> Path:
    return _write_script(
        tmp_path,
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        f"    for nm in {list(names)!r}:\n"
        "        rec = {'id': rid, 'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': nm, 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 1]}\n"
        "        sys.stdout.write(json.dumps(rec) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    sys.exit(3)  # mid-stream EOF: no done frame\n",
        name="resident_eof.py",
    )


def _one_shot_clean_script(tmp_path: Path, names=("OneShotA", "OneShotB", "OneShotC")) -> Path:
    return _write_script(
        tmp_path,
        "import json, sys\n"
        f"for nm in {list(names)!r}:\n"
        "    rec = {'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': nm, 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 1]}\n"
        "    sys.stdout.write(json.dumps(rec) + '\\n')\n"
        "sys.stdout.write(json.dumps({'kind': 'done', 'ok': True, 'visited_nodes': 9, 'truncated': False}) + '\\n')\n"
        "sys.stdout.flush()\n",
        name="oneshot_clean.py",
    )


def _one_shot_eof_script(tmp_path: Path, names=("ShotEofA",)) -> Path:
    return _write_script(
        tmp_path,
        "import json, sys\n"
        f"for nm in {list(names)!r}:\n"
        "    rec = {'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': nm, 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 1]}\n"
        "    sys.stdout.write(json.dumps(rec) + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.exit(4)  # EOF: no done frame\n",
        name="oneshot_eof.py",
    )


def _text_node20(seg: str) -> dict:
    return _node_dict20(
        seg,
        role="textbox",
        raw_role="text",
        text=seg,
        text_truncated=False,
        actions=[],
        atspi_path=[0, 0, 0],
    )


def _resident_text_eof_script(tmp_path: Path) -> Path:
    return _write_script(
        tmp_path,
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    for seg in ('ResidSegA', 'ResidSegB'):\n"
        "        rec = {'id': rid, 'kind': 'node', 'role': 'textbox', 'raw_role': 'text', 'name': seg, 'value': None, 'text': seg, 'text_truncated': False, 'actions': [], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 0]}\n"
        "        sys.stdout.write(json.dumps(rec) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    sys.exit(3)  # mid-stream EOF: no done\n",
        name="resident_text_eof.py",
    )


def _one_shot_text_clean_script(tmp_path: Path) -> Path:
    return _write_script(
        tmp_path,
        "import json, sys\n"
        "for seg in ('ShotSegA', 'ShotSegB', 'ShotSegC'):\n"
        "    rec = {'kind': 'node', 'role': 'textbox', 'raw_role': 'text', 'name': seg, 'value': None, 'text': seg, 'text_truncated': False, 'actions': [], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 0]}\n"
        "    sys.stdout.write(json.dumps(rec) + '\\n')\n"
        "sys.stdout.write(json.dumps({'kind': 'done', 'ok': True, 'visited_nodes': 9, 'truncated': False}) + '\\n')\n"
        "sys.stdout.flush()\n",
        name="oneshot_text_clean.py",
    )


def test_eof_partial_completes_or_stays_honest(tmp_path: Path):
    # [SLOW-REAL partially] (r20 merged) Mid-stream EOF without done must
    # never look silently complete: a clean one-shot completes and clears
    # flags; a one-shot EOF stays honestly partial; below the budget
    # floor the resident prefix stands; extract_text follows the same law.
    resident = _resident_eof_script(tmp_path)
    oneshot = _one_shot_clean_script(tmp_path)
    oneshot_eof = _one_shot_eof_script(tmp_path)

    async def scenario_complete():
        collector = atspi_mod.AtspiCollector(
            worker_cmd=[sys.executable, str(resident)],
            one_shot_cmd=[sys.executable, str(oneshot)],
        )
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert [e.name for e in elements] == ["OneShotA", "OneShotB", "OneShotC"]
            assert meta["partial"] is False
            assert meta["truncated"] is False
            assert meta["timed_out"] is False
            assert meta["error_code"] is None
            assert meta["resident"] is False
            assert meta["visited_nodes"] == 9
        finally:
            await collector.close()

    asyncio.run(scenario_complete())

    async def scenario_both_eof():
        collector = atspi_mod.AtspiCollector(
            worker_cmd=[sys.executable, str(resident)],
            one_shot_cmd=[sys.executable, str(oneshot_eof)],
        )
        try:
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert [e.name for e in elements] == ["ShotEofA"]
            assert meta["partial"] is True
            assert meta["truncated"] is True
            assert meta["traversal_truncated"] is True
            assert meta["error_code"] == "worker_eof_partial"
            assert meta["partial_count"] == 1
            assert meta["raw_count"] == 1
        finally:
            await collector.close()

    asyncio.run(scenario_both_eof())

    async def scenario_below_floor():
        collector = atspi_mod.AtspiCollector(timeout_sec=0.35)
        try:
            one_shot_calls = {"n": 0}

            async def fake_worker(op, args, timeout_sec=None):
                await asyncio.sleep(0.3)  # leaves < FALLBACK_MIN_REMAINING_SEC
                return (
                    [_node_dict20("ResidA"), _node_dict20("ResidB")],
                    {
                        "id": 1,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_eof_partial",
                        "partial": True,
                        "truncated": True,
                        "partial_count": 2,
                        "eof_without_done": True,
                    },
                    False,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                one_shot_calls["n"] += 1
                return ([_node_dict20("ShouldNotRun")], False, {})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_one_shot  # type: ignore[method-assign]
            elements, meta = await collector.collect(screen_size=(1920, 1080))
            assert one_shot_calls["n"] == 0
            assert [e.name for e in elements] == ["ResidA", "ResidB"]
            assert meta["partial"] is True
            assert meta["truncated"] is True
            assert meta["error_code"] == "worker_eof_partial"
            assert meta["partial_count"] == 2
            assert meta["resident"] is False
        finally:
            await collector.close()

    asyncio.run(scenario_below_floor())

    # extract_text: EOF partial completed via one-shot (real scripts).
    resident_t = _resident_text_eof_script(tmp_path)
    oneshot_t = _one_shot_text_clean_script(tmp_path)

    async def scenario_extract_complete():
        collector = atspi_mod.AtspiCollector(
            worker_cmd=[sys.executable, str(resident_t)],
            one_shot_cmd=[sys.executable, str(oneshot_t)],
        )
        try:
            out = await collector.extract_text()
            assert "ShotSegA" in out["text"]
            assert "ShotSegB" in out["text"]
            assert "ShotSegC" in out["text"]
            assert "ResidSegA" not in out["text"]
            assert not out.get("partial")
            assert not out.get("error_code")
            assert out["source"] == "atspi_text_fallback"
        finally:
            await collector.close()

    asyncio.run(scenario_extract_complete())

    # extract_text: budget spent on the EOF prefix -> honest partial (EOF
    # is not a timeout), no new traversal.
    async def scenario_extract_honest():
        collector = atspi_mod.AtspiCollector(timeout_sec=0.35)
        try:
            collect_calls = {"n": 0}

            async def fake_worker(op, args, timeout_sec=None):
                await asyncio.sleep(0.3)
                return (
                    [_text_node20("AlphaSeg"), _text_node20("BetaSeg")],
                    {
                        "id": 1,
                        "kind": "done",
                        "ok": False,
                        "error_code": "worker_eof_partial",
                        "partial": True,
                        "truncated": True,
                        "partial_count": 2,
                        "eof_without_done": True,
                    },
                    False,
                )

            async def fake_collect(**kwargs):
                collect_calls["n"] += 1
                return ([], {})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector.collect = fake_collect  # type: ignore[method-assign]
            out = await collector.extract_text(timeout_sec=0.35)
            assert collect_calls["n"] == 0
            assert "AlphaSeg" in out["text"] and "BetaSeg" in out["text"]
            assert out["partial"] is True
            assert out["truncated"] is True
            assert out["error_code"] == "worker_eof_partial"
            assert out["timed_out"] is False
        finally:
            await collector.close()

    asyncio.run(scenario_extract_honest())


def test_one_shot_eof_synthesis_and_bare_done(tmp_path: Path):
    # [SLOW-REAL] (r20 merged) EOF with no done synthesizes an honest
    # partial meta; a bare done IS a completion (empty meta != EOF).
    eof_script = _one_shot_eof_script(tmp_path)
    bare_done = _write_script(
        tmp_path,
        "import json, sys\n"
        "rec = {'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': 'Btn', 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': 'Win', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 1]}\n"
        "sys.stdout.write(json.dumps(rec) + '\\n')\n"
        "sys.stdout.write(json.dumps({'kind': 'done', 'ok': True}) + '\\n')\n"
        "sys.stdout.flush()\n",
        name="oneshot_bare_done.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(eof_script)])
        try:
            records, timed_out, meta = await collector._run_one_shot_worker_with_meta(
                ["--max-nodes=250"], timeout_sec=5.0
            )
            assert timed_out is False
            assert [r.get("name") for r in records] == ["ShotEofA"]
            assert meta["error_code"] == "worker_eof_partial"
            assert meta["partial"] is True
            assert meta["truncated"] is True
            assert meta["partial_count"] == 1

            collector2 = atspi_mod.AtspiCollector(one_shot_cmd=[sys.executable, str(bare_done)])
            try:
                records2, timed_out2, meta2 = await collector2._run_one_shot_worker_with_meta(
                    ["--max-nodes=250"], timeout_sec=5.0
                )
                assert timed_out2 is False
                assert [r.get("name") for r in records2] == ["Btn"]
                assert "error_code" not in meta2
                assert not meta2.get("partial")
            finally:
                await collector2.close()
        finally:
            await collector.close()

    asyncio.run(scenario())


def test_stream_error_isolation_under_concurrency():
    # (r16+r17 merged) Concurrent collects never cross-attribute stream
    # errors; per-call meta carries each call's own error; the legacy
    # shared field is lock-backed and never torn under threaded hammering.
    async def scenario_concurrent():
        collector = atspi_mod.AtspiCollector(timeout_sec=1.5)
        try:
            async def fake_worker(op, args, timeout_sec=None):
                pid = int(args["target_pid"])
                await asyncio.sleep(0.04 if pid == 111 else 0.01)
                collector._last_stream_error = f"resident-boom-{pid}"
                await asyncio.sleep(0)
                return (
                    [],
                    {
                        "error_code": "worker_stream_error",
                        "stream_error": f"resident-boom-{pid}",
                    },
                    False,
                )

            async def fake_one_shot(worker_args, timeout_sec=None, deadline=None):
                pid = next(
                    int(a.split("=", 1)[1])
                    for a in worker_args
                    if str(a).startswith("--target-pid=")
                )
                if pid == 222:
                    await asyncio.sleep(0.02)
                    collector._last_stream_error = "oneshot-boom-222"
                    return (
                        [_node("Node222", pid=222)],
                        False,
                        {"stream_error": "oneshot-boom-222", "visited_nodes": 1},
                    )
                await asyncio.sleep(0.15)
                return ([_node("Node111", pid=111)], False, {"visited_nodes": 1})

            collector._call_worker = fake_worker  # type: ignore[method-assign]
            collector._run_one_shot_worker_with_meta = fake_one_shot  # type: ignore[method-assign]
            (els1, meta1), (els2, meta2) = await asyncio.gather(
                collector.collect(target_pid=111, screen_size=(1920, 1080)),
                collector.collect(target_pid=222, screen_size=(1920, 1080)),
            )
            assert [e.name for e in els1] == ["Node111"]
            assert [e.name for e in els2] == ["Node222"]
            assert meta1["resident_stream_error"] == "resident-boom-111"
            assert meta1["one_shot_stream_error"] is None
            assert meta1["worker_stream_error"] == "resident-boom-111"
            assert meta2["resident_stream_error"] == "resident-boom-222"
            assert meta2["one_shot_stream_error"] == "oneshot-boom-222"
            assert meta2["worker_stream_error"] == "oneshot-boom-222"
        finally:
            await collector.close()

    asyncio.run(scenario_concurrent())

    async def scenario_per_call_meta():
        collector = atspi_mod.AtspiCollector()
        try:
            async def fake_stream(cmd, *, timeout_sec, input_bytes=None):
                marker = str(cmd[-1])
                await asyncio.sleep(0.01)
                return {
                    "objects": [],
                    "timed_out": False,
                    "stream_error": f"boom-{marker}",
                    "spawn_error": None,
                    "pid": None,
                    "returncode": 1,
                    "bad_line_count": 0,
                    "bad_line_error": None,
                }

            collector._run_one_shot_stream = fake_stream  # type: ignore[method-assign]
            (_r1, _t1, meta1), (_r2, _t2, meta2) = await asyncio.gather(
                collector._run_one_shot_worker_with_meta(["--tag=alpha"], timeout_sec=1.0),
                collector._run_one_shot_worker_with_meta(["--tag=beta"], timeout_sec=1.0),
            )
            assert meta1["stream_error"] == "boom---tag=alpha" or meta1["stream_error"].endswith("alpha")
            assert meta2["stream_error"].endswith("beta")
            assert meta1["stream_error"] != meta2["stream_error"]
            assert collector._last_stream_error in (meta1["stream_error"], meta2["stream_error"])
        finally:
            await collector.close()

    asyncio.run(scenario_per_call_meta())

    # Threaded hammer: values read back are always whole (lock-backed).
    collector = atspi_mod.AtspiCollector()
    valid = re.compile(r"^err-\d+-\d+$")
    failures: list[str] = []
    counts = {"reads": 0}
    counts_lock = threading.Lock()

    def hammer(tid: int) -> None:
        for i in range(100):
            collector._last_stream_error = f"err-{tid}-{i}"
            value = collector._last_stream_error
            with counts_lock:
                counts["reads"] += 1
            if value is not None and not valid.match(value):
                failures.append(repr(value))

    threads = [threading.Thread(target=hammer, args=(t,)) for t in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert failures == []
    assert counts["reads"] == 4 * 100


# ---------------------------------------------------------------------------
# 9. 原生 ui_action 语义动作（r1+r2+r7 合并；plan 2.4/3.4.2）
# ---------------------------------------------------------------------------


class _PerformerAcc:
    def __init__(self, role, name="", actions=None, editable=None, value_iface=None):
        self._role = role
        self._name = name
        self._actions = actions
        self._editable = editable
        self._value_iface = value_iface
        self.action_calls: list[int] = []

    def get_role_name(self):
        return self._role

    def get_name(self):
        return self._name

    def get_action_iface(self):
        if self._actions is None:
            return None
        return _ActionIface(self._actions, self.action_calls)

    def get_editable_text_iface(self):
        return self._editable

    def get_value_iface(self):
        return self._value_iface

    def get_text_iface(self):
        return None


class _Editable:
    def __init__(self, result=True):
        self._result = result
        self.text = None

    def set_text_contents(self, text):
        self.text = text
        return self._result


class _Value:
    def __init__(self, result=True):
        self._result = result
        self.value = None

    def set_current_value(self, value):
        self.value = value
        return self._result


def test_invoke_keeps_original_index_and_entries():
    # invoke must address the ORIGINAL AT-SPI index (empty-named actions
    # are kept positionally); lookup/extract share the same entries and
    # context resolution. (r1+r2 merged; dead-helper absence assert dropped.)
    node = _PerformerAcc("push button", "Save", actions=["click", "", "activate"])
    out = atspi_mod._perform_action_on_accessible(node, kind="invoke", action_name="Activate")
    assert out["ok"] is True
    assert out["action_index"] == 2  # NOT shifted to 1 by filtering the empty name
    assert out["action_name"] == "activate"
    assert node.action_calls == [2]
    assert out["actions"] == ["click", "", "activate"]
    assert out["action_entries"] == [
        {"index": 0, "name": "click"},
        {"index": 1, "name": ""},
        {"index": 2, "name": "activate"},
    ]
    assert [e["name"] for e in atspi_mod._accessible_action_entries(node)] == ["click", "", "activate"]
    assert out["snapshot_stale"] is True and out["mutated"] is True

    first_empty = _PerformerAcc("push button", "Odd", actions=["", "activate"])
    default = atspi_mod._perform_action_on_accessible(first_empty, kind="invoke")
    assert default["ok"] is True
    assert default["action_index"] == 0  # default is the original first action
    assert first_empty.action_calls == [0]

    # Lookup + extract share entries/context (r2).
    button = _FakeAcc(
        "push button", "Save", bbox=(10, 10, 90, 30), actions=["click", "", "activate"]
    )
    desktop = _wrap([button])
    expected_entries = [
        {"index": 0, "name": "click"},
        {"index": 1, "name": ""},
        {"index": 2, "name": "activate"},
    ]
    assert atspi_mod._accessible_action_entries(button) == expected_entries

    rec = atspi_mod._lookup_record(desktop, _FakeAtspi, [0, 0, 0])
    assert rec is not None and rec["name"] == "Save"
    assert rec["action_entries"] == expected_entries
    assert rec["actions"] == ["click", "", "activate"]
    assert rec["app_name"] == "App" and rec["app_pid"] == 222 and rec["frame_title"] == "Win"

    rec2, _go = atspi_mod._extract_node_record(
        button, _FakeAtspi, "App", 222, "Win", [0, 0, 1200, 900], [0, 0, 0]
    )
    assert rec2 is not None
    assert rec2["action_entries"] == expected_entries
    assert [e["name"] for e in atspi_mod._accessible_action_entries(button)] == ["click", "", "activate"]

    node2, app_name, app_pid, frame_title, frame_bbox = atspi_mod._resolve_path_context(
        desktop, _FakeAtspi, [0, 0, 0]
    )
    assert node2 is button
    assert (app_name, app_pid, frame_title) == ("App", 222, "Win")
    assert frame_bbox == [0, 0, 1200, 900]
    assert atspi_mod._lookup_record(desktop, _FakeAtspi, [9, 9, 9]) is None


def test_set_value_matrix():
    # (r1 x4 merged sequential) bool False is never a fake success;
    # editable rejection falls back to Value; success carries stale/mutated.
    editable = _Editable(result=False)
    node = _PerformerAcc("entry", "Title", editable=editable)
    out = atspi_mod._perform_action_on_accessible(node, kind="set_value", value="New")
    assert out["ok"] is False
    assert out["error_code"] == "set_value_rejected"
    assert out["read_only"] is True
    assert out["role"] == "textbox"
    assert "editable_text" in out["supported_interfaces"]
    assert out["snapshot_stale"] is False

    value_iface = _Value(result=False)
    node = _PerformerAcc("slider", "Volume", value_iface=value_iface)
    out = atspi_mod._perform_action_on_accessible(node, kind="set_value", value="0.5")
    assert out["ok"] is False
    assert out["error_code"] == "set_value_rejected"
    assert out["read_only"] is True
    assert out["via"] == "value"
    assert "value" in out["supported_interfaces"]

    editable = _Editable(result=False)
    value_iface = _Value(result=True)
    node = _PerformerAcc("spin button", "Amount", editable=editable, value_iface=value_iface)
    out = atspi_mod._perform_action_on_accessible(node, kind="set_value", value="0.25")
    assert out["ok"] is True
    assert out["via"] == "value"
    assert out["value"] == 0.25
    assert value_iface.value == 0.25
    assert out["snapshot_stale"] is True and out["mutated"] is True

    editable = _Editable(result=True)
    node = _PerformerAcc("entry", "Title", editable=editable)
    out = atspi_mod._perform_action_on_accessible(node, kind="set_value", value="Hello")
    assert out["ok"] is True and out["via"] == "editable_text" and out["value"] == "Hello"
    assert editable.text == "Hello"
    assert out["snapshot_stale"] is True

    value_iface = _Value(result=True)
    slider = _PerformerAcc("slider", "Volume", value_iface=value_iface)
    out2 = atspi_mod._perform_action_on_accessible(slider, kind="set_value", value="0.75")
    assert out2["ok"] is True and out2["via"] == "value" and value_iface.value == 0.75


def _resident_empty_done_script(tmp_path: Path) -> Path:
    return _write_script(
        tmp_path,
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        name="resident_empty.py",
    )


def test_perform_action_dash_value_and_isolated_shim_forms(tmp_path: Path):
    # [SLOW-REAL] (r7 merged) A dash-leading value must travel in equals
    # form over argv (never parsed as a flag); the isolated-worker shim
    # parses both equals and legacy space forms.
    argv_path = tmp_path / "argv.json"
    oneshot = _write_script(
        tmp_path,
        "import json, sys\n"
        f"open({str(argv_path)!r}, 'w').write(json.dumps(sys.argv))\n"
        "sys.stdout.write(json.dumps({'kind': 'done', 'ok': True, 'action_result': {'ok': True, 'actions': [], 'value': '-x'}}) + '\\n')\n"
        "sys.stdout.flush()\n",
        name="oneshot_action.py",
    )
    resident = _resident_empty_done_script(tmp_path)

    async def scenario():
        collector = atspi_mod.AtspiCollector(
            worker_cmd=[sys.executable, str(resident)],
            one_shot_cmd=[sys.executable, str(oneshot)],
        )
        try:
            result = await collector.perform_action(
                [0, 0, 1], action="set_value", value="-x"
            )
            assert result["ok"] is True
            assert result["source"] == "one_shot_worker"
            assert result["timed_out"] is False
            argv = json.loads(argv_path.read_text(encoding="utf-8"))
            assert "--action-value=-x" in argv
            assert "--action-value" not in argv
            assert "--action-path=[0, 0, 1]" in argv
            assert "--action-kind=set_value" in argv
        finally:
            await collector.close()

    asyncio.run(scenario())

    capture = tmp_path / "rpc_args.jsonl"
    script = _write_script(
        tmp_path,
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        f"    with open({str(capture)!r}, 'a') as fh:\n"
        "        fh.write(json.dumps(req.get('args') or {}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'id': rid, 'kind': 'done', 'ok': True}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        name="shim_capture.py",
    )

    async def scenario2():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            records, timed_out = await collector._run_isolated_worker(
                ["--target-frame-title=-weird", "--max-depth=9"], timeout_sec=2.0
            )
            assert timed_out is False and records == []
            records2, timed_out2 = await collector._run_isolated_worker(
                ["--target-frame-title", "-weird2", "--max-depth", "7"], timeout_sec=2.0
            )
            assert timed_out2 is False and records2 == []
        finally:
            await collector.close()
        sent = [json.loads(x) for x in capture.read_text(encoding="utf-8").splitlines() if x.strip()]
        assert sent[0]["target_frame_title"] == "-weird"
        assert sent[0]["max_depth"] == 9
        assert sent[1]["target_frame_title"] == "-weird2"
        assert sent[1]["max_depth"] == 7

    asyncio.run(scenario2())


def test_perform_action_one_shot_timeout_not_overwritten(tmp_path: Path):
    # [SLOW-REAL] (r7) The one-shot timeout classification must survive
    # result enrichment (was forced False).
    oneshot = _write_script(
        tmp_path,
        "import time\ntime.sleep(30)\n",
        name="oneshot_hang.py",
    )
    resident = _resident_empty_done_script(tmp_path)

    async def scenario():
        collector = atspi_mod.AtspiCollector(
            timeout_sec=0.5,
            worker_cmd=[sys.executable, str(resident)],
            one_shot_cmd=[sys.executable, str(oneshot)],
        )
        try:
            result = await collector.perform_action(
                [0, 0, 1], action="set_value", value="-x"
            )
            assert result["ok"] is False
            assert result["error_code"] == "atspi_worker_timeout"
            assert result["timed_out"] is True
            assert result["partial"] is True
            assert result["truncated"] is True
            assert result["source"] == "one_shot_worker"
        finally:
            await collector.close()

    asyncio.run(scenario())


def test_collect_max_nodes_5000_infers_whole_tree_depth_rpc(tmp_path: Path):
    # [SLOW-REAL] (r2) max_nodes=5000 (ui_find whole-tree) infers the hard
    # depth top over RPC; default stays 14; explicit depth wins. The RPC
    # argv capture is the wire observation of the collector's contract.
    capture = tmp_path / "rpc_args.jsonl"
    script = _write_script(
        tmp_path,
        f"""
        import json, sys
        for line in sys.stdin:
            req = json.loads(line)
            rid = req.get("id")
            args = req.get("args") or {{}}
            with open({str(capture)!r}, "a") as fh:
                fh.write(json.dumps(args) + "\\n")
            sys.stdout.write(json.dumps({{"id": rid, "kind": "node", "role": "button", "raw_role": "push button", "name": "DeepNamedBtn", "value": None, "text": None, "actions": ["click"], "states": [], "bbox": [10, 10, 80, 30], "app_name": "Fake", "app_pid": 42, "frame_title": "Win", "frame_bbox": [0, 0, 800, 600], "atspi_path": [0, 0, 0]}}) + "\\n")
            sys.stdout.write(json.dumps({{"id": rid, "kind": "done", "ok": True, "app_count": 1, "raw_count": 1, "truncated": False, "visited_nodes": 3, "max_visited_nodes": 5000, "max_nodes": args.get("max_nodes"), "max_depth": args.get("max_depth"), "max_raw_depth": 128, "raw_depth_capped": False, "eff_depth_capped": False, "raw_depth_pruned_count": 0, "eff_depth_pruned_count": 0, "records_capped": False, "visited_capped": False, "cycle_skipped": 0}}) + "\\n")
            sys.stdout.flush()
        """,
        name="depth_rpc.py",
    )

    async def scenario():
        collector = atspi_mod.AtspiCollector(worker_cmd=[sys.executable, str(script)])
        try:
            _els, meta = await collector.collect(screen_size=(1920, 1080))
            assert meta["max_depth"] == atspi_mod.DEFAULT_MAX_DEPTH
            _els2, meta2 = await collector.collect(
                screen_size=(1920, 1080), max_nodes=5000
            )
            assert meta2["max_depth"] == atspi_mod.MAX_EFF_DEPTH_HARD
            assert meta2["max_nodes"] == 5000
            _els3, meta3 = await collector.collect(
                screen_size=(1920, 1080), max_nodes=5000, max_depth=20
            )
            assert meta3["max_depth"] == 20
        finally:
            await collector.close()
        sent = [json.loads(line) for line in capture.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert [s.get("max_depth") for s in sent] == [
            atspi_mod.DEFAULT_MAX_DEPTH,
            atspi_mod.MAX_EFF_DEPTH_HARD,
            20,
        ]

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 10. Native ui_find（全窗树 + OCR 回退）与覆盖率补盲/OCR 聚类
#     （phase2 + daemon r19 合并；plan 2.3.5/2.4。daemon 路由元数据层见
#     test_daemon_interaction_unit.py。）
# ---------------------------------------------------------------------------


def _png_bytes(w: int = 320, h: int = 240) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), "white").save(buf, format="PNG")
    return buf.getvalue()


def _del(role="button", name="Btn", bbox=(100, 200, 80, 30), source="atspi", states=None, value=None, handle=None):
    return UIElement(
        ref="",
        source=source,
        role=role,
        name=name,
        value=value,
        states=list(states or []),
        bbox_screen=[int(v) for v in bbox],
        center=[int(bbox[0]) + int(bbox[2]) // 2, int(bbox[1]) + int(bbox[3]) // 2],
        backend_handle=dict(handle or {}),
    )


def test_search_native_elements_beyond_render_cap():
    from ghostdesk.sandbox.daemon import search_native_elements

    els = [_del(name=f"Item {i}", bbox=(10, 10 + i, 80, 12)) for i in range(300)]
    els.append(_del(name="The Needle", bbox=(10, 900, 80, 12)))
    pairs = search_native_elements(els, text="needle")
    assert len(pairs) == 1
    assert pairs[0][0].name == "The Needle"
    offscreen = [_del(name="OffNeedle", bbox=(10, 10, 80, 12), states=["offscreen"])]
    assert search_native_elements(offscreen, text="needle", in_viewport=True, screen_size=(1920, 1080)) == []


class _DaemonFakeSway:
    def __init__(self, windows):
        self._windows = windows

    async def list_windows(self):
        return list(self._windows)

    async def get_active_window(self):
        return next((w for w in self._windows if w.get("focused")), self._windows[0] if self._windows else None)

    async def get_screen_size(self):
        return (1920, 1080)

    async def capture_screenshot(self, allow_placeholder=True):
        return (_png_bytes(), (1920, 1080))


class _DaemonFakeAtspiClient:
    def __init__(self, elements):
        self._elements = elements
        self.calls = []

    async def collect(self, **kwargs):
        self.calls.append(kwargs)
        return (list(self._elements), {"timed_out": False})


class _DaemonFakeOcr:
    def __init__(self, elements):
        self._elements = elements

    async def recognize(self, _png, roi=None):
        return (list(self._elements), {"count": len(self._elements)})


def _bare_native_daemon(atspi_elements, ocr_elements):
    import collections as _collections

    from ghostdesk.sandbox.coords import CoordinateMapper
    from ghostdesk.sandbox.daemon import ActionLock, GhostDeskDaemon

    rt = GhostDeskDaemon.__new__(GhostDeskDaemon)
    win = {"id": 7, "pid": 222, "focused": True, "visible": True, "floating": False,
           "app_id": "native-app", "window_class": "", "name": "Native",
           "rect": {"x": 0, "y": 0, "width": 1920, "height": 1080}}
    rt.sway = _DaemonFakeSway([win])
    rt.browser = SimpleNamespace(
        is_running=False, mode="zero_cdp",
        get_browser_state=lambda: asyncio.sleep(0, result={"running": False, "url": "", "title": ""}),
    )
    rt.atspi = _DaemonFakeAtspiClient(atspi_elements)
    rt.ocr = _DaemonFakeOcr(ocr_elements)
    rt.coords = CoordinateMapper()
    rt.action_lock = ActionLock()
    rt.latest_snapshot = None
    rt._snapshots = _collections.OrderedDict()
    rt._snapshot_invalidated = False
    rt.last_screenshot_bytes = None
    rt.last_screenshot_scale_size = None
    return rt


def test_daemon_ui_find_native_full_tree_registers_refs():
    els = [_del(name=f"Item {i}", bbox=(10, 10 + i, 80, 12)) for i in range(300)]
    els.append(_del(name="Hidden Needle", bbox=(10, 900, 80, 12)))
    rt = _bare_native_daemon(els, [])
    result = asyncio.run(rt.ui_find(text="needle"))
    assert result["ok"] is True
    assert result["total"] == 1
    assert result["source"] == "atspi"
    assert result["matches"][0]["ref"] == "@e1"
    assert rt.atspi.calls and rt.atspi.calls[0].get("max_nodes") == 5000
    assert rt.latest_snapshot is not None
    assert rt.latest_snapshot.elements[0].ref == "@e1"


def test_daemon_ui_find_ocr_fallback_when_atspi_misses():
    rt = _bare_native_daemon([], [_del("text_block", "OCR Needle", bbox=(50, 500, 200, 20), source="ocr")])
    result = asyncio.run(rt.ui_find(text="needle"))
    assert result["ok"] is True
    assert result["source"] == "ocr_fallback"
    assert result["total"] == 1


def test_search_native_elements_matches_backend_text_field():
    # The collected `text` (backend_handle) joins name/value/context as a
    # haystack for both the substring and regex matchers, so a term past
    # the 160-char name truncation is still findable.
    from ghostdesk.sandbox.daemon import search_native_elements

    long_text = ("filler words here " * 20) + "tailterm"
    assert len(long_text) > 160
    els = [_del("label", long_text[:160], bbox=(10, 10, 400, 20), handle={"text": long_text})]
    assert len(search_native_elements(els, text="tailterm")) == 1
    assert len(search_native_elements(els, pattern="tailterm")) == 1
    assert search_native_elements(els, text="absentterm") == []
    # Elements without a text payload keep the historical name matching.
    bare = [_del("button", "Plain Button", bbox=(10, 40, 120, 24))]
    assert len(search_native_elements(bare, text="plain")) == 1


def test_daemon_ui_find_native_include_text_long_tail_and_label():
    # Native ui_find collects with include_text=True (like observe's
    # markdown route), so pure-text label nodes survive the worker and a
    # query term in the tail past the 160-char name truncation matches via
    # the text field; OCR fallback still only fires on a native miss.
    long_text = ("filler words here " * 20) + "deepneedle tail term"
    long_el = _del(
        "label", long_text[:160], bbox=(10, 10, 400, 20), handle={"text": long_text}
    )
    plain_label = _del(
        "label", "", bbox=(10, 40, 300, 16), handle={"text": "Pure label needleword"}
    )
    ocr_twin = _del("text_block", "OCR deepneedle", bbox=(10, 80, 200, 20), source="ocr")
    rt = _bare_native_daemon([long_el, plain_label], [ocr_twin])
    result = asyncio.run(rt.ui_find(text="deepneedle"))
    assert result["ok"] is True
    assert result["source"] == "atspi"  # native hit: OCR fallback not consulted
    assert result["total"] == 1
    assert rt.atspi.calls and rt.atspi.calls[0].get("include_text") is True
    assert rt.atspi.calls and rt.atspi.calls[0].get("max_nodes") == 5000
    label_res = asyncio.run(rt.ui_find(text="needleword"))
    assert label_res["ok"] is True
    assert label_res["source"] == "atspi"
    assert label_res["total"] == 1
    assert label_res["matches"][0]["role"] == "label"
    assert result["matches"][0]["ref"] == "@e1"


def test_daemon_ui_find_native_nearby_controls_same_parent_siblings():
    # A question stem matched by text gets its same-container radio options as
    # `nearby_controls`, ordered by `sibling_index` proximity and capped at 5;
    # every reported ref must be registered in the snapshot (clickable).
    stem = _del(
        "text_block", "Question 17", bbox=(100, 100, 400, 20),
        handle={"parent_path": [0, 1], "sibling_index": 0},
    )
    radios = [
        _del(
            "radio", f"Option {i}", bbox=(100, 140 + i * 30, 400, 24),
            handle={"parent_path": [0, 1], "sibling_index": i},
        )
        # Deliberately unordered: proximity ordering must come from
        # `sibling_index`, not list position.
        for i in (4, 2, 1, 7, 3, 6, 5)
    ]
    other_parent = _del(
        "button", "Unrelated", bbox=(100, 400, 120, 30),
        handle={"parent_path": [0, 9], "sibling_index": 1},
    )
    text_sibling = _del(
        "text_block", "Hint text", bbox=(100, 130, 400, 8),
        handle={"parent_path": [0, 1], "sibling_index": 1},
    )
    els = [stem, *radios, other_parent, text_sibling]
    rt = _bare_native_daemon(els, [])
    result = asyncio.run(rt.ui_find(text="question 17"))
    assert result["ok"] is True
    match = result["matches"][0]
    assert match["ref"] == "@e1"
    nearby = match["nearby_controls"]
    assert [n["name"] for n in nearby] == [f"Option {i}" for i in (1, 2, 3, 4, 5)]
    assert all(n["role"] == "radio" for n in nearby)
    assert all(n["checked"] is False for n in nearby)
    refs = [n["ref"] for n in nearby]
    assert len(set(refs)) == 5
    registered = {el.ref for el in rt.latest_snapshot.elements}
    assert set(refs) <= registered
    assert "@e1" not in refs


def test_daemon_ui_find_native_nearby_controls_spatial_fallback():
    # No `parent_path` (OCR-only / legacy records): nearest interactive
    # controls within a sane radius are reported, non-controls and far-away
    # elements are not, and proximity orders the list.
    target = _del("text_block", "Needle", bbox=(100, 100, 200, 20))
    near = _del("button", "Near", bbox=(100, 140, 120, 24))
    nearer = _del("checkbox", "Nearer", bbox=(100, 130, 120, 24), states=["checked"])
    far = _del("button", "Far", bbox=(100, 900, 120, 24))
    prose = _del("text_block", "Prose", bbox=(100, 124, 200, 10))
    rt = _bare_native_daemon([target, near, nearer, far, prose], [])
    result = asyncio.run(rt.ui_find(text="needle"))
    nearby = result["matches"][0]["nearby_controls"]
    assert [n["name"] for n in nearby] == ["Nearer", "Near"]
    assert [n["checked"] for n in nearby] == [True, None]
    refs = [n["ref"] for n in nearby]
    registered = {el.ref for el in rt.latest_snapshot.elements}
    assert set(refs) <= registered and "" not in refs


def test_native_nearby_controls_returns_empty_without_container_or_neighbors():
    from ghostdesk.sandbox.daemon import GhostDeskDaemon

    lone = _del("text_block", "Lone", bbox=(0, 0, 10, 10))
    assert GhostDeskDaemon._native_nearby_controls(lone, [lone]) == []


def test_blind_spot_body_coverage_matrix():
    # (phase2 + daemon-r19 merged) Coverage is judged on the body ROI
    # (top ~80px strip excluded); overlapping bboxes count once (union).
    from ghostdesk.sandbox.daemon import needs_visual_blind_spot

    els = [
        _del("button", "Save", bbox=(10, 10, 90, 30)),
        _del("button", "Open", bbox=(110, 10, 90, 30)),
        _del("menubar", "File", bbox=(0, 0, 1000, 40)),
    ]
    verdict = needs_visual_blind_spot(els, [0, 0, 1000, 1000])
    assert verdict["trigger"] is True
    assert verdict["body_count"] == 0
    assert verdict["body_roi"] == [0, 80, 1000, 920]

    els = [_del("text_block", "Body", bbox=(0, 80, 1000, 920))]
    verdict = needs_visual_blind_spot(els, [0, 0, 1000, 1000])
    assert verdict["trigger"] is False
    assert verdict["coverage"] > 0.9

    els = [
        _del("button", "Left", bbox=(0, 80, 500, 460)),
        _del("button", "Right", bbox=(250, 80, 500, 460)),
    ]
    verdict = needs_visual_blind_spot(els, [0, 0, 1000, 1000])
    # Body ROI [0,80,1000,920] (920_000 px). Union = 750*460 = 345_000;
    # the naive sum would be 460_000 (coverage 0.5).
    assert verdict["coverage"] == pytest.approx(0.375)
    assert verdict["body_count"] == 2
    assert verdict["body_roi"] == [0, 80, 1000, 920]


def test_cluster_ocr_paragraphs_splits_on_large_gap():
    from ghostdesk.sandbox.daemon import cluster_ocr_paragraphs

    els = [
        _del("text_block", "line one", bbox=(10, 100, 200, 16), source="ocr"),
        _del("text_block", "line two", bbox=(10, 122, 200, 16), source="ocr"),
        _del("text_block", "new para", bbox=(10, 400, 200, 16), source="ocr"),
    ]
    text = cluster_ocr_paragraphs(els)
    assert "line one\nline two" in text
    assert "\n\nnew para" in text


def test_resolve_target_window_prefers_active_and_explicit():
    from ghostdesk.sandbox.daemon import GhostDeskDaemon

    windows = [
        {"id": 1, "pid": 111, "focused": False, "visible": True, "name": "Bg"},
        {"id": 2, "pid": 222, "focused": True, "visible": True, "name": "Fg"},
    ]
    assert GhostDeskDaemon._resolve_target_window(windows)["id"] == 2
    assert GhostDeskDaemon._resolve_target_window(windows, window_id=1)["id"] == 1
    assert GhostDeskDaemon._resolve_target_window(windows, overview=True) is None
    assert GhostDeskDaemon._resolve_target_window(windows, window_id=99) is None


# ---------------------------------------------------------------------------
# 11. OCR 缓存契约（r10/r19/r20 合并；缓存的“仅推理一次”即性能契约本身，
#     计数断言保留但已并入行为断言：命中文本/meta/计数器一致性）
# ---------------------------------------------------------------------------


def _white_png(w=1920, h=1080) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), "white").save(buf, format="PNG")
    return buf.getvalue()


def _solid_png(value: int, w=64, h=48, compress_level=6) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (value, 0, 0)).save(
        buf, format="PNG", compress_level=compress_level
    )
    return buf.getvalue()


class _FakeOcrEngine:
    def __init__(self):
        self.calls: list[tuple[int, int, int]] = []

    def __call__(self, arr):
        self.calls.append(arr.shape)
        _h, w, _c = arr.shape
        text = f"crop{w}x{_h}"
        return ([[[[2, 2], [20, 2], [20, 14], [2, 14]], text, 0.9]], None)


class _RaceFakeOcrEngine:
    """Fake ONNX engine whose text encodes the crop's first red pixel."""

    def __call__(self, arr):
        text = f"val{int(arr[0, 0, 0])}"
        return ([[[[2, 2], [20, 2], [20, 14], [2, 14]], text, 0.9]], None)


def _meta_key(meta):
    return (
        meta["cache_hit"],
        meta["phash"],
        tuple(meta["roi"]),
        meta["count"],
        meta["total_cache_hits"],
        meta["total_cache_misses"],
    )


def test_ocr_cache_roi_keying_and_size_less_miss():
    # (r10 merged) Local-crop entries never satisfy full-screen requests
    # (sized or size-less); same-size repeats hit on both entrances.
    png = _white_png()
    fake = _FakeOcrEngine()
    engine = RapidOcrEngine()
    engine._engine = fake

    els, meta = engine.recognize_sync(png, roi=[0, 0, 800, 600])
    assert meta["cache_hit"] is False
    assert [e.name for e in els] == ["crop800x600"]
    assert len(fake.calls) == 1

    els, meta = engine.recognize_sync(png, roi=None)
    assert meta["cache_hit"] is False
    assert [e.name for e in els] == ["crop1920x1080"]
    assert meta["roi"] == [0, 0, 1920, 1080]
    assert len(fake.calls) == 2

    els, meta = engine.recognize_sync(png, roi=None)
    assert meta["cache_hit"] is True
    assert [e.name for e in els] == ["crop1920x1080"]
    els, meta = engine.recognize_sync(png, roi=[0, 0, 800, 600])
    assert meta["cache_hit"] is True
    assert [e.name for e in els] == ["crop800x600"]
    assert len(fake.calls) == 2
    assert engine.cache_hits == 2 and engine.cache_misses == 2

    digest = hashlib.blake2b(png, digest_size=8).digest()
    assert engine._lookup_byte_cache(digest, None, img_size=(1920, 1080)) is not None
    assert engine._lookup_byte_cache(digest, [0, 0, 800, 600], img_size=(1920, 1080)) is not None
    assert engine._lookup_byte_cache(digest, [0, 0, 1024, 768], img_size=(1920, 1080)) is None

    # Local-only cache: size-less full-screen lookup must miss (r10).
    png2 = _white_png()
    fake2 = _FakeOcrEngine()
    engine2 = RapidOcrEngine()
    engine2._engine = fake2
    engine2.recognize_sync(png2, roi=[0, 0, 800, 600])
    digest2 = hashlib.blake2b(png2, digest_size=8).digest()
    assert engine2._lookup_byte_cache(digest2, None) is None
    assert engine2._lookup_byte_cache(digest2, None, img_size=(1920, 1080)) is None
    assert engine2._lookup_byte_cache(digest2, None, img_size=(800, 600)) is not None

    # Async same-size repeat hits (r10).
    png3 = _white_png(800, 600)
    fake3 = _FakeOcrEngine()
    engine3 = RapidOcrEngine()
    engine3._engine = fake3

    async def scenario():
        _els, meta1 = await engine3.recognize(png3, roi=None)
        assert meta1["cache_hit"] is False
        assert len(fake3.calls) == 1
        _els, meta2 = await engine3.recognize(png3, roi=None)
        assert meta2["cache_hit"] is True
        assert len(fake3.calls) == 1

    asyncio.run(scenario())


def test_ocr_cache_cross_entrance_consistency():
    # (r19 merged) Sync/async entrances agree on miss->hit sequence, meta
    # and counters; byte-miss/pHash-hit works in both orders.
    png = _solid_png(200)

    sync_engine = RapidOcrEngine()
    sync_fake = _FakeOcrEngine()
    sync_engine._engine = sync_fake
    s_els1, s_meta1 = sync_engine.recognize_sync(png, roi=None)
    s_els2, s_meta2 = sync_engine.recognize_sync(png, roi=None)

    async_engine = RapidOcrEngine()
    async_fake = _FakeOcrEngine()
    async_engine._engine = async_fake

    async def scenario():
        a_els1, a_meta1 = await async_engine.recognize(png, roi=None)
        a_els2, a_meta2 = await async_engine.recognize(png, roi=None)
        return (a_els1, a_meta1, a_els2, a_meta2)

    a_els1, a_meta1, a_els2, a_meta2 = asyncio.run(scenario())
    assert _meta_key(s_meta1) == _meta_key(a_meta1)
    assert _meta_key(s_meta2) == _meta_key(a_meta2)
    assert s_meta1["cache_hit"] is False and s_meta2["cache_hit"] is True
    assert [e.name for e in s_els1] == [e.name for e in a_els1]
    assert [e.name for e in s_els2] == [e.name for e in a_els2]
    assert len(sync_fake.calls) == len(async_fake.calls) == 1
    assert sync_engine.cache_hits == async_engine.cache_hits == 1
    assert sync_engine.cache_misses == async_engine.cache_misses == 1

    png1 = _solid_png(90, compress_level=0)
    png2 = _solid_png(90, compress_level=9)
    assert png1 != png2
    assert (
        hashlib.blake2b(png1, digest_size=8).digest()
        != hashlib.blake2b(png2, digest_size=8).digest()
    )

    engine = RapidOcrEngine()
    fake = _FakeOcrEngine()
    engine._engine = fake
    els1, meta1 = engine.recognize_sync(png1, roi=None)
    assert meta1["cache_hit"] is False

    async def scenario2():
        els2, meta2 = await engine.recognize(png2, roi=None)
        els3, meta3 = await engine.recognize(png1, roi=None)
        return (els2, meta2, els3, meta3)

    els2, meta2, els3, meta3 = asyncio.run(scenario2())
    assert meta2["cache_hit"] is True
    assert meta2["phash"] == meta1["phash"]
    assert [e.name for e in els2] == [e.name for e in els1]
    assert meta3["cache_hit"] is True
    assert [e.name for e in els3] == [e.name for e in els1]
    assert len(fake.calls) == 1
    assert engine.cache_misses == 1 and engine.cache_hits == 2

    engine2 = RapidOcrEngine()
    fake2 = _FakeOcrEngine()
    engine2._engine = fake2

    async def scenario3():
        return await engine2.recognize(png1, roi=None)

    b_els1, b_meta1 = asyncio.run(scenario3())
    assert b_meta1["cache_hit"] is False
    b_els2, b_meta2 = engine2.recognize_sync(png2, roi=None)
    assert b_meta2["cache_hit"] is True
    assert b_meta2["phash"] == b_meta1["phash"]
    assert [e.name for e in b_els2] == [e.name for e in b_els1]
    assert len(fake2.calls) == 1
    assert engine2.cache_misses == 1 and engine2.cache_hits == 1


def test_ocr_decode_off_loop_and_byte_hit_no_decode(monkeypatch):
    # (r19+r20 merged) Miss decodes off the loop thread (loop stays
    # responsive); a byte hit performs no decode at all.
    png = _solid_png(123)
    fake = _FakeOcrEngine()
    engine = RapidOcrEngine()
    engine._engine = fake

    orig_decode = ocr_mod._decode_gray_roi
    orig_rgb = ocr_mod._decode_rgb_roi
    decode_threads: list[int] = []

    def slow_decode(screenshot_bytes, roi):
        decode_threads.append(threading.get_ident())
        time.sleep(0.35)  # fake slow full-PNG decode
        return orig_decode(screenshot_bytes, roi)

    def counting_rgb(data, roi_rect):
        decode_threads.append(threading.get_ident())
        return orig_rgb(data, roi_rect)

    monkeypatch.setattr(ocr_mod, "_decode_gray_roi", slow_decode)
    monkeypatch.setattr(ocr_mod, "_decode_rgb_roi", counting_rgb)

    async def scenario():
        loop_thread = threading.get_ident()
        task = asyncio.create_task(engine.recognize(png, roi=None))
        ticks = 0
        while not task.done():
            await asyncio.sleep(0.02)
            ticks += 1
        els, meta = await asyncio.wait_for(task, timeout=5)
        return (loop_thread, ticks, els, meta)

    loop_thread, ticks, els, meta = asyncio.run(scenario())
    assert meta["cache_hit"] is False
    assert [e.name for e in els] == ["crop64x48"]
    assert len(fake.calls) == 1
    assert decode_threads and all(t != loop_thread for t in decode_threads)
    assert ticks >= 5
    count_after_miss = len(decode_threads)

    async def scenario2():
        return await engine.recognize(png, roi=None)

    _els2, meta2 = asyncio.run(scenario2())
    assert meta2["cache_hit"] is True
    assert len(decode_threads) == count_after_miss  # byte hit: no decode


def test_ocr_concurrent_cache_and_engine_race_safety():
    # [SLOW-REAL ~3s] (r10 merged) Cache append/lookup racing on threads
    # never raises and never cross-wires entries; concurrent first
    # recognize_sync builds the ONNX engine exactly once.
    w, h = 32, 24
    seed_png = _solid_png(7, w, h)
    seed_digest = hashlib.blake2b(seed_png, digest_size=8).digest()
    seed_phash = 0x0123456789ABCDEF
    palette = []
    for i, value in enumerate((40, 90, 140, 190)):
        png = _solid_png(value, w, h)
        palette.append(
            (
                png,
                hashlib.blake2b(png, digest_size=8).digest(),
                0xF0F0F0F0F0F0F0F0 ^ (i * 0x1111111111111111),
                f"val{value}",
            )
        )

    engine = RapidOcrEngine(cache_capacity=64)
    engine._engine = _RaceFakeOcrEngine()
    engine._run_inference(
        seed_png,
        (0, 0, w, h),
        seed_phash,
        seed_digest,
        np.zeros((2, 2), dtype=np.uint8),
        time.perf_counter(),
        image_size=(w, h),
    )
    seed_entry = engine._lookup_byte_cache(seed_digest, None, img_size=(w, h))
    assert seed_entry is not None
    assert [it[4] for it in seed_entry.items] == ["val7"]

    errors: list[str] = []
    counts = {"writer": 0, "reader": 0, "seed_hits": 0}
    counts_lock = threading.Lock()
    barrier = threading.Barrier(4)  # 2 writers + reader + main

    def _writer(offset: int) -> None:
        try:
            barrier.wait()
            deadline = time.monotonic() + 3.0
            n = 0
            idx = offset
            while time.monotonic() < deadline:
                png, digest, phash, _text = palette[idx % len(palette)]
                engine._run_inference(
                    png,
                    (0, 0, w, h),
                    phash,
                    digest,
                    np.zeros((2, 2), dtype=np.uint8),
                    time.perf_counter(),
                    image_size=(w, h),
                )
                idx += 1
                n += 1
            with counts_lock:
                counts["writer"] += n
        except BaseException as exc:  # surfaced via `errors` assertion below
            errors.append(f"writer{offset}: {type(exc).__name__}: {exc}")

    def _reader() -> None:
        try:
            barrier.wait()
            deadline = time.monotonic() + 3.0
            grid = np.zeros((2, 2), dtype=np.uint8)
            n = 0
            seed_hits = 0
            while time.monotonic() < deadline:
                hit = engine._lookup_byte_cache(seed_digest, None, img_size=(w, h))
                if hit is not None:
                    seed_hits += 1
                    assert hit is seed_entry, "byte lookup crossed to another entry"
                hit = engine._lookup_phash_cache(seed_phash, (w, h), grid_thumb=grid)
                if hit is not None:
                    seed_hits += 1
                    assert hit is seed_entry, "phash lookup crossed to another entry"
                for _png, digest, phash, text in palette:
                    hit = engine._lookup_byte_cache(digest, [0, 0, w, h], img_size=(w, h))
                    if hit is not None:
                        assert hit.byte_digest == digest
                        assert hit.roi_origin == (0, 0) and hit.roi_size == (w, h)
                        assert [it[4] for it in hit.items] == [text]
                    hit = engine._lookup_phash_cache(phash, (w, h), grid_thumb=grid)
                    if hit is not None:
                        assert hit.phash == phash
                        assert [it[4] for it in hit.items] == [text]
                n += 1
            with counts_lock:
                counts["reader"] += n
                counts["seed_hits"] += seed_hits
        except BaseException as exc:  # surfaced via `errors` assertion below
            errors.append(f"reader: {type(exc).__name__}: {exc}")

    threads = [
        threading.Thread(target=_writer, args=(0,), daemon=True),
        threading.Thread(target=_writer, args=(1,), daemon=True),
        threading.Thread(target=_reader, daemon=True),
    ]
    for t in threads:
        t.start()
    barrier.wait()
    for t in threads:
        t.join(timeout=10)
    assert not any(t.is_alive() for t in threads), "concurrent OCR thread hung"
    assert errors == []
    assert counts["writer"] > 0 and counts["reader"] > 0

    for png, digest, phash, _text in (palette[0], palette[1]):
        engine._run_inference(
            png,
            (0, 0, w, h),
            phash,
            digest,
            np.zeros((2, 2), dtype=np.uint8),
            time.perf_counter(),
            image_size=(w, h),
        )
    a_png, a_digest, _a_phash, a_text = palette[0]
    b_png, b_digest, _b_phash, b_text = palette[1]
    hit_a = engine._lookup_byte_cache(a_digest, [0, 0, w, h], img_size=(w, h))
    assert hit_a is not None and [it[4] for it in hit_a.items] == [a_text]
    assert engine._lookup_byte_cache(a_digest, None, img_size=(999, 999)) is None
    assert engine._lookup_byte_cache(b_digest, [0, 0, 10, 10], img_size=(w, h)) is None
    hit_p = engine._lookup_phash_cache(palette[0][2], (w, h), grid_thumb=np.zeros((2, 2), dtype=np.uint8))
    assert hit_p is not None and hit_p.byte_digest == a_digest
    assert [it[4] for it in hit_p.items] == [a_text]
    els, meta = engine.recognize_sync(a_png, roi=[0, 0, w, h])
    assert meta["cache_hit"] is True and [e.name for e in els] == [a_text]
    els, meta = engine.recognize_sync(b_png, roi=None)
    assert meta["cache_hit"] is True and [e.name for e in els] == [b_text]
    els, meta = engine.recognize_sync(a_png, roi=[0, 0, 10, 10])
    assert meta["cache_hit"] is False  # wrong size: miss, inference runs

    # Concurrent first recognize_sync builds the engine exactly once.
    constructions: list[int] = []
    constructions_lock = threading.Lock()

    class _CountingRapidOCR:
        def __init__(self):
            with constructions_lock:
                constructions.append(1)
            time.sleep(0.05)

        def __call__(self, arr):
            return ([[[[2, 2], [20, 2], [20, 14], [2, 14]], "hi", 0.9]], None)

    fake_mod = types.ModuleType("rapidocr_onnxruntime")
    fake_mod.RapidOCR = _CountingRapidOCR  # type: ignore[attr-defined]
    prev_mod = sys.modules.get("rapidocr_onnxruntime")
    sys.modules["rapidocr_onnxruntime"] = fake_mod
    try:
        engine2 = RapidOcrEngine()
        png = _solid_png(11, w, h)
        n_threads = 8
        barrier2 = threading.Barrier(n_threads + 1)
        errors2: list[str] = []
        names: list[list[str]] = []
        results_lock = threading.Lock()

        def _worker() -> None:
            try:
                barrier2.wait()
                els, _meta = engine2.recognize_sync(png, roi=None)
                with results_lock:
                    names.append([e.name for e in els])
            except BaseException as exc:  # surfaced via `errors2` assertion below
                with results_lock:
                    errors2.append(f"{type(exc).__name__}: {exc}")

        threads2 = [threading.Thread(target=_worker, daemon=True) for _ in range(n_threads)]
        for t in threads2:
            t.start()
        barrier2.wait()  # release all first-callers together
        for t in threads2:
            t.join(timeout=10)
        assert not any(t.is_alive() for t in threads2), "concurrent OCR thread hung"
        assert errors2 == []
        assert len(constructions) == 1
        assert engine2.is_loaded
        assert names == [["hi"]] * n_threads
    finally:
        if prev_mod is None:
            sys.modules.pop("rapidocr_onnxruntime", None)
        else:
            sys.modules["rapidocr_onnxruntime"] = prev_mod


def test_collect_fallback_argv_equals_forms(tmp_path: Path):
    # [SLOW-REAL] (r7) Collect's one-shot fallback must also use equals
    # form for dash-leading frame titles (and numeric flags), so the
    # worker shim never parses a title as a flag.
    argv_path = tmp_path / "argv.json"
    resident = _write_script(
        tmp_path,
        "import sys\nfor line in sys.stdin:\n    sys.exit(3)  # EOF, no done -> collect falls back\n",
        name="resident_eof.py",
    )
    oneshot = _write_script(
        tmp_path,
        "import json, sys\n"
        f"open({str(argv_path)!r}, 'w').write(json.dumps(sys.argv))\n"
        "sys.stdout.write(json.dumps({'kind': 'node', 'role': 'button', 'raw_role': 'push button', 'name': 'DashBtn', 'value': None, 'text': None, 'actions': ['click'], 'states': [], 'bbox': [10, 10, 80, 30], 'app_name': 'Fake', 'app_pid': 42, 'frame_title': '-weird Title', 'frame_bbox': [0, 0, 800, 600], 'atspi_path': [0, 0, 0]}) + '\\n')\n"
        "sys.stdout.flush()\n",
        name="oneshot_collect.py",
    )
    windows = [
        {"id": 7, "pid": 42, "name": "-weird Title",
         "content_rect_screen": {"x": 0, "y": 0, "width": 1920, "height": 1080}}
    ]

    async def scenario():
        collector = atspi_mod.AtspiCollector(
            worker_cmd=[sys.executable, str(resident)],
            one_shot_cmd=[sys.executable, str(oneshot)],
        )
        try:
            elements, meta = await collector.collect(
                sway_windows=windows, window_id=7, screen_size=(1920, 1080)
            )
            assert [e.name for e in elements] == ["DashBtn"]
            argv = json.loads(argv_path.read_text(encoding="utf-8"))
            assert "--target-frame-title=-weird Title" in argv
            assert "--target-frame-title" not in argv
            assert "--max-depth=14" in argv
            assert "--max-nodes=250" in argv
            assert "--target-pid=42" in argv
        finally:
            await collector.close()

    asyncio.run(scenario())


def test_fix_wayland_offset_prioritizes_target_window_id():
    from ghostdesk.sandbox.desktop import atspi_worker

    nodes = [
        {
            "role": "button",
            "name": "Save",
            "app_name": "App",
            "app_pid": 42,
            "frame_title": "Doc",
            "frame_bbox": [0, 0, 400, 300],
            "bbox": [20, 30, 60, 24],
        }
    ]
    windows = [
        {
            "id": 1,
            "pid": 42,
            "focused": True,
            "name": "Doc",
            "content_rect_screen": {"x": 0, "y": 0, "width": 400, "height": 300},
        },
        {
            "id": 2,
            "pid": 42,
            "focused": False,
            "name": "Doc",
            "content_rect_screen": {"x": 500, "y": 300, "width": 400, "height": 300},
        },
    ]
    shifted = atspi_worker.fix_wayland_offset(nodes, windows, target_window_id=2)
    assert shifted[0]["bbox"] == [520, 330, 60, 24]


def test_atspi_worker_doc_paragraph_norm_and_bidirectional_pid(monkeypatch):
    from ghostdesk.sandbox.desktop import atspi_worker

    assert atspi_worker.ROLE_NORMALIZATION["paragraph"] == "text_block"
    assert atspi_worker.ROLE_NORMALIZATION["document"] == "text_block"
    assert "paragraph" in atspi_worker._TEXT_SEGMENT_NAME_FALLBACK_ROLES
    assert "document" in atspi_worker._TEXT_SEGMENT_NAME_FALLBACK_ROLES

    fake_ancestry = {100: {100, 1}, 200: {200, 100, 1}}
    monkeypatch.setattr(
        atspi_worker,
        "_pid_ancestry",
        lambda pid, **_kw: fake_ancestry.get(int(pid), {int(pid)}),
    )
    btn = _FakeAcc("push button", "OK", bbox=(10, 10, 80, 28), actions=["click"])
    frame = _FakeAcc("frame", "ChildWindow", bbox=(0, 0, 800, 600), children=[btn])
    app = _FakeAcc("application", "HelperApp", pid=100, children=[frame])
    desktop = _FakeAcc("desktop", "Desktop", children=[app])
    records, _meta = atspi_worker._traverse_desktop(desktop, _FakeAtspi, target_pid=200, max_nodes=20)
    assert any(item["name"] == "OK" for item in records)


def test_perform_action_expected_meta_returns_stale_atspi_path():
    from ghostdesk.sandbox.desktop import atspi_worker

    node = _FakeAcc("push button", "ActualName", bbox=(10, 10, 80, 28), actions=["click"])
    res = atspi_worker._perform_action_on_accessible(
        node,
        kind="invoke",
        expected_meta={"app_pid": 999, "role": "button", "name": "OldName"},
        actual_app_pid=77,
    )
    assert res["ok"] is False
    assert res["error_code"] == "stale_atspi_path"

    # Multiline raw AT-SPI node name must still match whitespace-collapsed expected_meta["name"]
    multiline_node = _FakeAcc(
        "push button",
        "Line 1\n  Line 2\tItem",
        bbox=(10, 10, 80, 28),
        actions=["click"],
    )
    res_ml = atspi_worker._perform_action_on_accessible(
        multiline_node,
        kind="invoke",
        expected_meta={"app_pid": 77, "role": "button", "name": "Line 1 Line 2 Item"},
        actual_app_pid=77,
    )
    assert res_ml["ok"] is True

    # >140 char node name truncated by sanitize_untrusted_text must still match
    long_raw = "VeryLongLabel " * 15
    long_node = _FakeAcc("push button", long_raw, bbox=(10, 10, 80, 28), actions=["click"])
    long_collapsed = " ".join(long_raw.split())
    truncated_exp = long_collapsed[:139] + "…"
    res_long = atspi_worker._perform_action_on_accessible(
        long_node,
        kind="invoke",
        expected_meta={"app_pid": 77, "role": "button", "name": truncated_exp},
        actual_app_pid=77,
    )
    assert res_long["ok"] is True


def test_extract_text_propagates_worker_error(monkeypatch):
    async def scenario():
        collector = atspi_mod.AtspiCollector()

        async def _fake_call_worker(_op, _args, **_kw):
            return (
                [],
                {"kind": "done", "ok": False, "error_code": "atspi_walk_error", "error": "dbus hung"},
                False,
            )

        monkeypatch.setattr(collector, "_call_worker", _fake_call_worker)
        res = await collector.extract_text(sway_windows=[{"id": 1, "pid": 10, "name": "W"}], window_id=1)
        assert res["partial"] is True
        assert res["truncated"] is True
        assert res["error_code"] == "atspi_walk_error"
        assert "dbus hung" in res["error"]

    asyncio.run(scenario())


def test_ocr_single_imdecode_and_thread_cap(monkeypatch):
    import types

    seen_kwargs: list[dict[str, Any]] = []

    class _FakeRapidOCR:
        def __init__(self, **kwargs):
            seen_kwargs.append(dict(kwargs))

        def __call__(self, _arr):
            return ([([[2, 2], [40, 2], [40, 20], [2, 20]], "Alpha", 0.99)], None)

    fake_mod = types.ModuleType("rapidocr_onnxruntime")
    fake_mod.RapidOCR = _FakeRapidOCR
    prev_mod = sys.modules.get("rapidocr_onnxruntime")
    sys.modules["rapidocr_onnxruntime"] = fake_mod
    try:
        engine = RapidOcrEngine()
        png = _solid_png(140, 64, 48)
        imdecode_calls = 0
        if ocr_mod._cv2 is not None:
            orig_imdecode = ocr_mod._cv2.imdecode

            def _counting_imdecode(*args, **kwargs):
                nonlocal imdecode_calls
                imdecode_calls += 1
                return orig_imdecode(*args, **kwargs)

            monkeypatch.setattr(ocr_mod._cv2, "imdecode", _counting_imdecode)

        els, meta = engine.recognize_sync(png, roi=None)
        assert meta["cache_hit"] is False
        assert [e.name for e in els] == ["Alpha"]
        assert len(seen_kwargs) == 1
        assert 1 <= seen_kwargs[0]["intra_op_num_threads"] <= 4
        if ocr_mod._cv2 is not None:
            assert imdecode_calls == 1
    finally:
        if prev_mod is None:
            sys.modules.pop("rapidocr_onnxruntime", None)
        else:
            sys.modules["rapidocr_onnxruntime"] = prev_mod


def test_app_launcher_cleanup_no_sleep_and_electron_wine_defaults(monkeypatch, tmp_path: Path):
    from ghostdesk.sandbox.desktop.app_launcher import DesktopAppLauncher

    async def scenario():
        launcher = DesktopAppLauncher(
            sway=SimpleNamespace(
                display=":0",
                wayland_display="wayland-1",
                resolve_wayland_display=lambda: "wayland-1",
                resolve_swaysock=lambda: "/tmp/sway.sock",
                resolve_xwayland_display=lambda: ":0",
                resolve_x11_display=lambda: ":0",
            )
        )
        slept = []
        orig_sleep = asyncio.sleep

        async def _spy_sleep(sec):
            slept.append(sec)
            return await orig_sleep(0)

        monkeypatch.setattr("ghostdesk.sandbox.desktop.app_launcher.asyncio.sleep", _spy_sleep)
        await launcher.cleanup_all()
        assert slept == []

        seen_launch: list[tuple[list[str], dict[str, str]]] = []

        class _FakeProc:
            pid = 424242
            returncode = None

            def terminate(self):
                self.returncode = 0

            def kill(self):
                self.returncode = -9

            async def wait(self):
                return 0

        async def _fake_exec(*cmd, **kwargs):
            seen_launch.append((list(cmd), dict(kwargs.get("env") or {})))
            return _FakeProc()

        monkeypatch.setattr("ghostdesk.sandbox.desktop.app_launcher.asyncio.create_subprocess_exec", _fake_exec)
        monkeypatch.setattr("ghostdesk.sandbox.desktop.app_launcher.shutil.which", lambda name: f"/usr/bin/{name}")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
        monkeypatch.delenv("WINEPREFIX", raising=False)

        await launcher.launch("code", app_type="auto")
        cmd_e, env_e = seen_launch[-1]
        assert "--force-renderer-accessibility" in cmd_e
        assert env_e.get("ELECTRON_OZONE_PLATFORM_HINT") == "auto"

        await launcher.launch("notepad.exe", app_type="wine")
        assert str(tmp_path / ".wine") in launcher.spawned_wineprefixes

    asyncio.run(scenario())


