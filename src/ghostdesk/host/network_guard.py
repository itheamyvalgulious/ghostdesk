"""NetworkGuard: SSRF, Private Network & Cloud Metadata Protection.

Loopback destinations (127.0.0.0/8, ::1, IPv4-mapped ::ffff:127.0.0.0/104,
localhost, *.localhost, and loopback-resolving wildcard DNS such as
*.localtest.me / *.lvh.me / 127.0.0.1.nip.io) are always allowed on any port
and any path. RFC1918 private networks, link-local/CGNAT, container host
aliases and cloud metadata endpoints remain blocked when
`block_private_networks=True` (metadata is always blocked).
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

if TYPE_CHECKING:
    from .config import GhostDeskConfig

BLOCKED_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),  # RFC1918 Class A
    ipaddress.ip_network("172.16.0.0/12"),  # RFC1918 Class B
    ipaddress.ip_network("192.168.0.0/16"),  # RFC1918 Class C
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & Cloud Metadata (169.254.169.254)
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Tailscale overlay
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified / current network
)

BLOCKED_IPV6_NETWORKS = (
    ipaddress.ip_network("fe80::/10"),  # IPv6 Link-local
    ipaddress.ip_network("fc00::/7"),  # IPv6 Unique Local (ULA) & AWS fd00:ec2::254
    ipaddress.ip_network("::/128"),  # Unspecified
)

METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.azure.com",
        "metadata.tencentyun.com",
        "100.100.100.200",  # Alibaba Cloud metadata IP
    }
)

CONTAINER_HOST_ALIASES = frozenset(
    {
        "host.docker.internal",
        "host.containers.internal",
        "gateway.docker.internal",
    }
)

EMBEDDED_IPV4_RE = re.compile(r"(?:^|[.-])(\d{1,3}(?:[.-]\d{1,3}){3})(?:$|[.-])")


def _try_parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip().strip("[]")
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Detect integer or hex obfuscated IPv4 literals (e.g. 2852039166 or 0xa9fea9fe)
    if re.fullmatch(r"0x[0-9a-fA-F]{1,8}", cleaned):
        val = int(cleaned, 16)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    if re.fullmatch(r"\d{1,10}", cleaned):
        val = int(cleaned, 10)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    # Octal / multi-part dotted integer IPv4 (e.g. 0251.0376.0251.0376)
    if re.fullmatch(r"[0-9a-fA-FxX.]+", cleaned) and "." in cleaned:
        parts = cleaned.split(".")
        if 2 <= len(parts) <= 4:
            try:
                nums: list[int] = []
                for p in parts:
                    if p.lower().startswith("0x"):
                        nums.append(int(p, 16))
                    elif p.startswith("0") and len(p) > 1 and all(c in "01234567" for c in p):
                        nums.append(int(p, 8))
                    else:
                        nums.append(int(p, 10))
                if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
                    return ipaddress.IPv4Address(
                        (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
                    )
            except ValueError:
                pass
    return None


class NetworkGuard:
    """Validates outgoing URLs/hosts/IPs against RFC1918, cloud metadata, CGNAT; loopback is always allowed."""

    def __init__(
        self,
        block_private_networks: bool = True,
        allow_localhost_fixtures: bool = False,
        allowed_localhost_ports: list[int] | None = None,
        protected_internal_ports: tuple[int, ...] = (18080, 44780, 5900),
        gateway_port: int | None = 18080,
        allow_gateway_ui: bool = True,
    ) -> None:
        self.block_private_networks = block_private_networks
        # Legacy attributes retained for backwards-compatible construction and
        # introspection only; loopback access is no longer gated by any of them.
        self.allow_localhost_fixtures = allow_localhost_fixtures
        self.allowed_localhost_ports = set(allowed_localhost_ports or [])
        self.protected_internal_ports = set(protected_internal_ports)
        self.gateway_port = gateway_port
        self.allow_gateway_ui = allow_gateway_ui

    @classmethod
    def from_config(cls, cfg: GhostDeskConfig) -> NetworkGuard:
        ports: list[int] = []

        def _add(raw: Any) -> None:
            try:
                port = int(raw)
            except (TypeError, ValueError):
                return
            if 0 < port <= 65535 and port not in ports:
                ports.append(port)

        _add(getattr(cfg, "gateway_port", None))
        _add(getattr(cfg, "daemon_port", None))
        _add(getattr(cfg, "vnc_port", None))
        for env in (getattr(cfg, "envs", None) or {}).values():
            _add(getattr(env, "daemon_port", None))
            _add(getattr(env, "vnc_port", None))
        raw_gw_port = getattr(cfg, "gateway_port", 18080)
        try:
            gw_port = int(raw_gw_port) if raw_gw_port is not None else None
        except (TypeError, ValueError):
            gw_port = None
        return cls(
            block_private_networks=cfg.block_private_networks,
            allow_localhost_fixtures=cfg.allow_localhost_fixtures,
            allowed_localhost_ports=cfg.allowed_localhost_ports,
            protected_internal_ports=tuple(ports),
            gateway_port=gw_port,
            allow_gateway_ui=bool(getattr(cfg, "allow_gateway_ui", True)),
        )

    def check_ip(
        self,
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | str,
        port: int | None = None,
    ) -> tuple[bool, str]:
        if isinstance(ip_obj, str):
            parsed = _try_parse_ip_literal(ip_obj)
            if parsed is None:
                return False, f"Invalid IP literal: {ip_obj!r}"
            ip_obj = parsed

        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped

        # Cloud metadata IP is ALWAYS blocked regardless of block_private_networks
        if str(ip_obj) in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254"):
            return False, f"Cloud instance metadata endpoint {ip_obj} is strictly blocked"

        if ip_obj.is_loopback:
            return True, "loopback"

        if not self.block_private_networks:
            return True, "ok"

        if isinstance(ip_obj, ipaddress.IPv4Address):
            for net in BLOCKED_IPV4_NETWORKS:
                if ip_obj in net:
                    return False, f"Blocked private/reserved IPv4 target {ip_obj} in {net}"
            if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
                return False, f"Blocked non-public IPv4 target {ip_obj}"
        else:
            for net in BLOCKED_IPV6_NETWORKS:
                if ip_obj in net:
                    return False, f"Blocked private/link-local IPv6 target {ip_obj} in {net}"
            if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_multicast:
                return False, f"Blocked non-public IPv6 target {ip_obj}"

        return True, "ok"

    def check_host_target(
        self,
        host: str,
        port: int | None = None,
        resolve_dns: bool = False,
    ) -> tuple[bool, str]:
        cleaned = str(host or "").strip().lower().rstrip(".")
        if not cleaned:
            return False, "Empty target hostname"

        if cleaned in METADATA_HOSTNAMES:
            return False, f"Cloud metadata hostname {cleaned!r} is strictly blocked"

        if self.block_private_networks and cleaned in CONTAINER_HOST_ALIASES:
            return False, f"Container-to-host alias {cleaned!r} is blocked"

        if cleaned == "localhost" or cleaned.endswith(".localhost"):
            return True, "loopback"

        ip_lit = _try_parse_ip_literal(cleaned)
        if ip_lit is not None:
            return self.check_ip(ip_lit, port=port)

        # Loopback-resolving wildcard DNS services are always allowed.
        if cleaned.endswith((".localtest.me", ".lvh.me")):
            return True, "loopback"

        # Detect nip.io / sslip.io / xip.io DNS rebinding domains encoding private IPs
        if any(cleaned.endswith(suf) for suf in (".nip.io", ".sslip.io", ".xip.io")):
            m = EMBEDDED_IPV4_RE.search(cleaned)
            if m:
                embedded = m.group(1).replace("-", ".")
                emb_ip = _try_parse_ip_literal(embedded)
                if emb_ip is not None:
                    ok, reason = self.check_ip(emb_ip, port=port)
                    if not ok:
                        return False, f"Wildcard DNS rebinding host {cleaned!r} resolves to blocked IP ({reason})"

        if resolve_dns and self.block_private_networks:
            try:
                infos = socket.getaddrinfo(cleaned, port or 80, proto=socket.IPPROTO_TCP)
                for info in infos:
                    addr = info[4][0]
                    ok, reason = self.check_ip(addr, port=port)
                    if not ok:
                        return False, f"Hostname {cleaned!r} resolved to blocked IP {addr}: {reason}"
            except socket.gaierror:
                pass

        return True, "ok"

    def validate_url(self, url: str, resolve_dns: bool = False) -> tuple[bool, str]:
        raw = str(url or "").strip()
        if not raw:
            return False, "Empty URL"
        if raw in ("about:blank", "about:srcdoc"):
            return True, "ok"

        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme in ("javascript", "vbscript"):
            return False, f"Disallowed script URL scheme: {scheme}"
        if scheme == "data":
            return True, "ok"
        if scheme == "file":
            file_path = os.path.normpath(parsed.path or "")
            if file_path.startswith("/workspace/") or file_path == "/workspace":
                return True, "ok"
            return False, f"Local file:// URL outside /workspace is blocked: {file_path!r}"
        if scheme not in ("http", "https", "ws", "wss"):
            return False, f"Unsupported URL scheme: {scheme!r}"

        host = parsed.hostname
        if not host:
            return False, f"URL missing hostname: {raw!r}"
        try:
            port = parsed.port
        except ValueError:
            return False, f"Invalid port in URL: {raw!r}"
        if port is None:
            port = 443 if scheme in ("https", "wss") else 80

        return self.check_host_target(host, port=port, resolve_dns=resolve_dns)

    @staticmethod
    def render_firewall_script(backend: str = "nftables", allow_dns_port: int = 53) -> str:
        """Generate container egress firewall rules blocking RFC1918, link-local/metadata, and CGNAT."""
        mode = backend.strip().lower()
        if mode == "nftables":
            return f"""#!/usr/sbin/nft -f
# GhostDesk container egress isolation (blocks RFC1918, Cloud Metadata, Link-Local, CGNAT)
table inet ghostdesk_egress {{
    chain output {{
        type filter hook output priority 0; policy accept;

        # Allow container internal loopback (sway, daemon, wayvnc)
        oifname "lo" accept
        ct state established,related accept

        # Allow DNS queries to configured resolver before RFC1918 drop
        udp dport {int(allow_dns_port)} accept
        tcp dport {int(allow_dns_port)} accept

        # Always drop Cloud Instance Metadata & Link-Local
        ip daddr 169.254.0.0/16 reject with icmp type admin-prohibited
        ip6 daddr fe80::/10 reject with icmpv6 type admin-prohibited

        # Drop RFC1918 private LAN & CGNAT ranges
        ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }} reject with icmp type admin-prohibited
        ip6 daddr fc00::/7 reject with icmpv6 type admin-prohibited
    }}
}}
"""
        if mode == "iptables":
            return f"""#!/bin/sh
# GhostDesk container egress isolation (iptables + ip6tables)
set -eu

iptables -N GHOSTDESK_EGRESS 2>/dev/null || iptables -F GHOSTDESK_EGRESS
iptables -A GHOSTDESK_EGRESS -o lo -j ACCEPT
iptables -A GHOSTDESK_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A GHOSTDESK_EGRESS -p udp --dport {int(allow_dns_port)} -j ACCEPT
iptables -A GHOSTDESK_EGRESS -p tcp --dport {int(allow_dns_port)} -j ACCEPT
iptables -A GHOSTDESK_EGRESS -d 169.254.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
iptables -A GHOSTDESK_EGRESS -d 10.0.0.0/8 -j REJECT --reject-with icmp-admin-prohibited
iptables -A GHOSTDESK_EGRESS -d 172.16.0.0/12 -j REJECT --reject-with icmp-admin-prohibited
iptables -A GHOSTDESK_EGRESS -d 192.168.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
iptables -A GHOSTDESK_EGRESS -d 100.64.0.0/10 -j REJECT --reject-with icmp-admin-prohibited
iptables -C OUTPUT -j GHOSTDESK_EGRESS 2>/dev/null || iptables -I OUTPUT 1 -j GHOSTDESK_EGRESS

if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -N GHOSTDESK_EGRESS6 2>/dev/null || ip6tables -F GHOSTDESK_EGRESS6
    ip6tables -A GHOSTDESK_EGRESS6 -o lo -j ACCEPT
    ip6tables -A GHOSTDESK_EGRESS6 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip6tables -A GHOSTDESK_EGRESS6 -d fe80::/10 -j REJECT
    ip6tables -A GHOSTDESK_EGRESS6 -d fc00::/7 -j REJECT
    ip6tables -C OUTPUT -j GHOSTDESK_EGRESS6 2>/dev/null || ip6tables -I OUTPUT 1 -j GHOSTDESK_EGRESS6
fi
"""
        raise ValueError(f"Unsupported firewall backend {backend!r}; expected 'nftables' or 'iptables'")
