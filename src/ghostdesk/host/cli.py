"""GhostDesk Host Control Plane CLI (`ghostdesk`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

import uvicorn

from . import oauth
from .config import VALID_GPU_MODES, VALID_RUNTIME_DRIVERS, load_config
from .container import resolve_driver, run_system_doctor
from .gateway import create_gateway_app
from .mcp_tools import run_stdio_server
from .profiles import ProfileManager


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghostdesk",
        description="GhostDesk Host Control Plane, OAuth 2.1 MCP Gateway & Web Desktop Console CLI",
    )
    parser.add_argument("--config", help="Optional path to GhostDesk config.toml", default=None)

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # ghostdesk up
    p_up = sub.add_parser("up", help="Start the GhostDesk headless GPU desktop sandbox")
    p_up.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_up.add_argument("--gpu", choices=VALID_GPU_MODES, default=None)
    p_up.add_argument("--port", type=int, default=None, help="Gateway port override")
    p_up.add_argument("--env", default="default", help="Target sandbox environment name")

    # ghostdesk down
    p_down = sub.add_parser("down", help="Stop the GhostDesk sandbox")
    p_down.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_down.add_argument("--env", default="default")

    # ghostdesk status
    p_status = sub.add_parser("status", help="Inspect sandbox runtime and daemon health")
    p_status.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_status.add_argument("--env", default="default")

    # ghostdesk gateway
    p_gw = sub.add_parser("gateway", help="Run the unified OAuth 2.1 MCP + Web Desktop Console FastAPI gateway")
    p_gw.add_argument("--host", default=None, help="Bind host (default 127.0.0.1)")
    p_gw.add_argument("--port", type=int, default=None, help="Bind port (default 18080)")

    # ghostdesk ui
    p_ui = sub.add_parser("ui", help="Issue a one-time bootstrap token and print the authenticated /ui URL")
    p_ui.add_argument("--env", default="default")
    p_ui.add_argument("--host", default=None)
    p_ui.add_argument("--port", type=int, default=None)
    p_ui.add_argument("--ttl", type=int, default=600, help="Bootstrap token validity in seconds (default 600)")
    p_ui.add_argument("--json", action="store_true", help="Output JSON instead of plain URL")

    # ghostdesk mcp-client {create,list,revoke}
    p_mcp = sub.add_parser("mcp-client", help="Manage pre-issued environment-bound OAuth 2.1 MCP client credentials")
    p_mcp.add_argument("action", choices=("create", "list", "revoke"))
    p_mcp.add_argument("--env", default="default", help="Bound sandbox environment name")
    p_mcp.add_argument("--label", default="", help="Human-readable client label")
    p_mcp.add_argument("--client-id", default="", help="Client ID to revoke (when action=revoke)")
    p_mcp.add_argument("target_id", nargs="?", default="", help="Positional client_id for revoke")

    # ghostdesk mcp-stdio
    p_stdio = sub.add_parser("mcp-stdio", help="Run local Stdio JSON-RPC 2.0 MCP server")
    p_stdio.add_argument("--env", default="default")

    # ghostdesk profile {list,create,clean-locks}
    p_prof = sub.add_parser("profile", help="Manage isolated browser/desktop profiles and Singleton locks")
    p_prof.add_argument("action", choices=("list", "create", "clean-locks"))
    p_prof.add_argument("name", nargs="?", default="default", help="Profile name")
    p_prof.add_argument("--proxy", default=None, help="HTTP/SOCKS5 proxy URL")
    p_prof.add_argument("--tz", default=None, help="Timezone e.g. Asia/Shanghai")
    p_prof.add_argument("--lang", default=None, help="Locale e.g. zh_CN.UTF-8")
    p_prof.add_argument("--resolution", default=None, help="Screen resolution e.g. 1920x1080")
    p_prof.add_argument(
        "--terminate",
        action="store_true",
        help="Gracefully terminate active PIDs owning this profile before lock cleanup",
    )

    # ghostdesk snapshot {list,create,rollback,clone,delete}
    p_snap = sub.add_parser("snapshot", help="Manage atomic profile snapshots and cloning")
    p_snap.add_argument("action", choices=("list", "create", "rollback", "clone", "delete"))
    p_snap.add_argument("profile", nargs="?", default="default", help="Source/target profile name")
    p_snap.add_argument("snapshot", nargs="?", default="", help="Snapshot name (or destination profile for clone)")
    p_snap.add_argument("--overwrite", action="store_true", help="Overwrite destination profile on clone")

    # ghostdesk doctor
    p_doc = sub.add_parser("doctor", help="Run comprehensive host & sandbox readiness diagnostics")
    p_doc.add_argument("--driver", choices=VALID_RUNTIME_DRIVERS, default=None)
    p_doc.add_argument("--env", default="default")

    # ghostdesk agent-run
    p_agent = sub.add_parser("agent-run", help="Run an OpenAI-compatible Multimodal/LLM Agent via OAuth 2.1 MCP")
    p_agent.add_argument("--prompt", required=True, help="Task instruction for the autonomous agent")
    p_agent.add_argument("--api-base", required=True, help="OpenAI-compatible API base URL (e.g. https://.../api/v1)")
    p_agent.add_argument("--api-key", default="", help="API key (or set OPENAI_API_KEY)")
    p_agent.add_argument("--model", default="qwen", help="Model name (default: qwen)")
    p_agent.add_argument("--env", default="default", help="Target sandbox environment")
    p_agent.add_argument("--gateway-url", default="", help="Override gateway URL")
    p_agent.add_argument("--max-steps", type=int, default=30, help="Max agent turns (default: 30)")
    p_agent.add_argument("--no-multimodal", action="store_true", help="Disable VLM image_url injection")
    p_agent.add_argument("--output-json", default="", help="Optional path to save full execution transcript JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.config)

    cmd = args.subcommand

    if cmd == "up":
        if args.driver:
            cfg.runtime_driver = args.driver
        if args.gpu:
            cfg.gpu_mode = args.gpu
            env = cfg.ensure_env(args.env)
            env.gpu_mode = args.gpu
        if args.port:
            cfg.gateway_port = args.port
        drv = resolve_driver(cfg, override=args.driver)
        result = drv.up(env_name=args.env)
        _print_json(result)
        return 0 if result.get("ok") else 1

    if cmd == "down":
        drv = resolve_driver(cfg, override=args.driver)
        result = drv.down(env_name=args.env)
        _print_json(result)
        return 0 if result.get("ok") else 1

    if cmd == "status":
        drv = resolve_driver(cfg, override=args.driver)
        _print_json(drv.status(env_name=args.env))
        return 0

    if cmd == "gateway":
        host = args.host or cfg.gateway_host
        port = args.port or cfg.gateway_port
        cfg.gateway_host = host
        cfg.gateway_port = port
        app = create_gateway_app(cfg)
        uvicorn.run(app, host=host, port=port, log_level="info")
        return 0

    if cmd == "ui":
        host = args.host or cfg.gateway_host
        port = args.port or cfg.gateway_port
        token = oauth.create_ui_bootstrap_token(cfg, env_name=args.env, ttl=args.ttl)
        url = f"http://{host}:{port}/ui?token={token}"
        if args.json:
            _print_json({"env": args.env, "url": url, "expires_in": args.ttl})
        else:
            sys.stdout.write(url + "\n")
            sys.stdout.flush()
        return 0

    if cmd == "mcp-client":
        if args.action == "create":
            cid, secret = oauth.create_client(cfg, env_name=args.env, label=args.label)
            _print_json(
                {
                    "env": args.env,
                    "label": args.label,
                    "client_id": cid,
                    "client_secret": secret,
                    "mcp_endpoint": f"http://{cfg.gateway_host}:{cfg.gateway_port}/mcp",
                    "token_endpoint": f"http://{cfg.gateway_host}:{cfg.gateway_port}/oauth/token",
                    "note": "client_secret is shown ONLY once and stored solely as a salted SHA-256 hash.",
                }
            )
            return 0
        if args.action == "list":
            env_filter = None if args.env == "all" else args.env
            _print_json({"clients": oauth.list_clients(cfg, env_name=env_filter)})
            return 0
        if args.action == "revoke":
            cid = (args.client_id or args.target_id).strip()
            if not cid:
                parser.error("mcp-client revoke requires --client-id <ID> or positional <ID>")
            revoked = oauth.revoke_client(cfg, cid)
            _print_json({"client_id": cid, "revoked": revoked})
            return 0 if revoked else 1

    if cmd == "mcp-stdio":
        asyncio.run(run_stdio_server(cfg, env_name=args.env))
        return 0

    if cmd == "profile":
        pm = ProfileManager(cfg)
        if args.action == "list":
            _print_json({"profiles": pm.list_profiles()})
            return 0
        if args.action == "create":
            meta = pm.ensure_profile(
                args.name,
                proxy=args.proxy,
                tz=args.tz or cfg.tz,
                lang=args.lang or cfg.lang,
                resolution=args.resolution or cfg.resolution,
            )
            _print_json(meta)
            return 0
        if args.action == "clean-locks":
            res = pm.clean_singleton_locks(args.name, terminate_active=args.terminate)
            _print_json(res)
            return 0 if res.get("cleared") else 1

    if cmd == "snapshot":
        pm = ProfileManager(cfg)
        if args.action == "list":
            _print_json({"profile": args.profile, "snapshots": pm.list_snapshots(args.profile)})
            return 0
        if args.action == "create":
            if not args.snapshot:
                parser.error("snapshot create requires <profile> <snapshot>")
            _print_json(pm.create_snapshot(args.profile, args.snapshot))
            return 0
        if args.action == "rollback":
            if not args.snapshot:
                parser.error("snapshot rollback requires <profile> <snapshot>")
            _print_json(pm.rollback_snapshot(args.profile, args.snapshot))
            return 0
        if args.action == "clone":
            if not args.snapshot:
                parser.error("snapshot clone requires <src_profile> <dst_profile>")
            _print_json(pm.clone_profile(args.profile, args.snapshot, overwrite=args.overwrite))
            return 0
        if args.action == "delete":
            if not args.snapshot:
                parser.error("snapshot delete requires <profile> <snapshot>")
            deleted = pm.delete_snapshot(args.profile, args.snapshot)
            _print_json({"profile": args.profile, "snapshot": args.snapshot, "deleted": deleted})
            return 0 if deleted else 1

    if cmd == "doctor":
        drv = resolve_driver(cfg, override=args.driver) if args.driver else None
        report = run_system_doctor(cfg, env_name=args.env, driver=drv)
        _print_json(report)
        return 0 if report.get("ok") else 1

    if cmd == "agent-run":
        import os as _os
        from pathlib import Path as _Path
        from .agent_runner import GhostDeskAgentRunner

        api_key = args.api_key or _os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            parser.error("agent-run requires --api-key or OPENAI_API_KEY")
        gw_url = args.gateway_url or f"http://{cfg.gateway_host}:{cfg.gateway_port}"
        cid, csec = oauth.create_client(cfg, env_name=args.env, label="cli-agent-run")

        async def _run_cli_agent():
            runner = GhostDeskAgentRunner(
                gateway_url=gw_url,
                client_id=cid,
                client_secret=csec,
                llm_base_url=args.api_base,
                llm_api_key=api_key,
                model=args.model,
                max_steps=args.max_steps,
                max_images_in_context=0 if args.no_multimodal else 2,
                transcript_path=args.output_json or None,
            )
            try:
                return await runner.run(args.prompt)
            finally:
                await runner.aclose()

        res = asyncio.run(_run_cli_agent())
        payload = res.to_dict()
        if args.output_json:
            _Path(args.output_json).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        _print_json(payload)
        return 0 if res.ok else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
