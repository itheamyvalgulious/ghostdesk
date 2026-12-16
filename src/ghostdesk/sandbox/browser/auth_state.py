"""Stealth Pipe-CDP browser authentication state export & import (`BrowserAuthMixin`).

Extracts cookies (including `HttpOnly`) via `Storage.getCookies` and web
storage (`localStorage`/`sessionStorage`) via isolated-world `Page.createIsolatedWorld`
+ `Runtime.evaluate` — strictly ZERO `Runtime.enable`.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from urllib.parse import urlparse

from ghostdesk.domain_utils import (
    domain_matches,
    extract_base_domain,
    normalize_domains,
    normalize_site_url,
)

logger = logging.getLogger(__name__)

AUTH_ISOLATED_WORLD_NAME = "ghostdesk-auth"
MAX_ORIGIN_STORAGE_BYTES = 512 * 1024
MAX_TOTAL_STORAGE_BYTES = 2 * 1024 * 1024

_ALLOWED_COOKIE_SET_FIELDS: tuple[str, ...] = (
    "name",
    "value",
    "domain",
    "path",
    "secure",
    "httpOnly",
    "sameSite",
    "expires",
    "priority",
    "sameParty",
    "sourceScheme",
    "partitionKey",
)
_VALID_SAME_SITE = {"Strict", "Lax", "None"}


def _sanitize_cookie_for_set(raw: Any) -> dict[str, Any] | None:
    """Normalize a stored cookie dict into a valid CDP `Network.CookieParam`."""
    if not isinstance(raw, dict):
        return None
    name = raw.get("name")
    value = raw.get("value")
    domain = raw.get("domain")
    url = raw.get("url")
    if not isinstance(name, str) or not name:
        return None
    if not isinstance(value, str):
        return None
    if not domain and not url:
        return None

    out: dict[str, Any] = {}
    for field in _ALLOWED_COOKIE_SET_FIELDS:
        if field not in raw:
            continue
        val = raw[field]
        if val is None:
            continue
        if field == "sameSite":
            norm_ss = str(val).strip().capitalize()
            if norm_ss in _VALID_SAME_SITE:
                out[field] = norm_ss
            continue
        if field == "expires":
            if bool(raw.get("session")):
                continue
            try:
                exp = float(val)
            except (TypeError, ValueError):
                continue
            if exp <= 0:
                continue
            out[field] = exp
            continue
        if field == "partitionKey" and not val:
            continue
        out[field] = val

    if url and "domain" not in out:
        out["url"] = str(url)
    if "path" not in out:
        out["path"] = "/"
    return out


def _origin_from_url(url: str | None) -> str | None:
    text = str(url or "").strip()
    if not text.startswith(("http://", "https://")):
        return None
    try:
        parsed = urlparse(text)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc}"


class BrowserAuthMixin:
    """Export/import browser cookies and origin storage via Pipe CDP without `Runtime.enable`."""

    async def _auth_isolated_eval(
        self,
        cdp: Any,
        session_id: str,
        target_id: str,
        expression: str,
        *,
        timeout: float = 8.0,
    ) -> Any:
        frame_id = str(target_id or "")
        try:
            get_ft = getattr(cdp, "get_frame_tree", None)
            if callable(get_ft):
                try:
                    ft_res = await get_ft(session_id, timeout=timeout)
                except TypeError:
                    ft_res = await get_ft(session_id)
            else:
                ft_res = await cdp.send(
                    "Page.getFrameTree", {}, session_id=session_id, timeout=timeout
                )
            if isinstance(ft_res, dict):
                tree = ft_res.get("frameTree") or ft_res
                if isinstance(tree, dict):
                    fnode = tree.get("frame") if isinstance(tree.get("frame"), dict) else tree
                    if fnode and fnode.get("id"):
                        frame_id = str(fnode["id"])
        except Exception:
            pass

        if not frame_id:
            raise RuntimeError("Could not resolve frameId for isolated auth world")

        create_world = getattr(cdp, "create_isolated_world", None)
        if callable(create_world):
            iso = await create_world(
                session_id, frame_id, AUTH_ISOLATED_WORLD_NAME, timeout=timeout
            )
        else:
            iso = await cdp.send(
                "Page.createIsolatedWorld",
                {
                    "frameId": frame_id,
                    "worldName": AUTH_ISOLATED_WORLD_NAME,
                    "grantUniveralAccess": False,
                },
                session_id=session_id,
                timeout=timeout,
            )
        ctx_id = iso.get("executionContextId") if isinstance(iso, dict) else None
        if ctx_id is None:
            raise RuntimeError("Page.createIsolatedWorld returned no executionContextId")

        eval_res = await cdp.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "contextId": int(ctx_id),
                "returnByValue": True,
                "awaitPromise": False,
            },
            session_id=session_id,
            timeout=timeout,
        )
        if isinstance(eval_res, dict) and eval_res.get("exceptionDetails"):
            raise RuntimeError(f"Auth isolated eval exception: {eval_res['exceptionDetails']}")
        result_obj = eval_res.get("result") if isinstance(eval_res, dict) else None
        if isinstance(result_obj, dict) and "value" in result_obj:
            return result_obj.get("value")
        return None

    async def _fetch_all_cookies(self, cdp: Any) -> list[dict[str, Any]]:
        try:
            res = await cdp.send("Storage.getCookies", {})
            cookies = res.get("cookies") if isinstance(res, dict) else None
            if isinstance(cookies, list):
                return [c for c in cookies if isinstance(c, dict)]
        except Exception:
            pass
        res = await cdp.send("Network.getAllCookies", {})
        cookies = res.get("cookies") if isinstance(res, dict) else None
        return [c for c in cookies if isinstance(c, dict)] if isinstance(cookies, list) else []

    async def export_auth_state(
        self,
        *,
        site: str | None = None,
        domains: list[str] | str | None = None,
        include_all_domains: bool = False,
        include_local_storage: bool = True,
        include_session_storage: bool = False,
        start_browser_if_stopped: bool = True,
    ) -> dict[str, Any]:
        """Extract matching cookies and origin web storage from Chrome via Pipe CDP."""
        if self.is_running and self.mode == "zero_cdp":
            return {
                "ok": False,
                "error_code": "zero_cdp_unsupported",
                "error": (
                    "Browser is running in zero_cdp mode (no Pipe CDP); restart or open a page "
                    "in stealth_cdp mode to salvage credentials."
                ),
            }

        cdp = getattr(self.launcher, "cdp", None)
        if not self.is_running or cdp is None or not getattr(cdp, "is_connected", False):
            if not start_browser_if_stopped and not self.is_running:
                return {
                    "ok": False,
                    "error_code": "browser_stopped",
                    "error": "Browser is stopped and start_browser_if_stopped=False",
                }
            cdp = await self.ensure_started(mode="stealth_cdp", initial_url="about:blank")
        if cdp is None or not getattr(cdp, "is_connected", False):
            return {
                "ok": False,
                "error_code": "cdp_unavailable",
                "error": "Pipe CDP is not connected",
            }

        bstate = await self.get_browser_state()
        active_url = str(bstate.get("url") or "")
        active_title = str(bstate.get("title") or "")
        explicit_site = normalize_site_url(site) if site else ""
        effective_site = explicit_site or (
            active_url if active_url.startswith(("http://", "https://")) else ""
        )

        if include_all_domains:
            effective_domains: list[str] = []
        else:
            effective_domains = normalize_domains(domains, fallback_site=effective_site)
            if not effective_domains:
                return {
                    "ok": False,
                    "error_code": "site_or_domains_required",
                    "error": (
                        "Cannot infer target site or domains (active tab is not http/https); "
                        "pass site, domains, or include_all_domains=true."
                    ),
                }

        warnings: list[str] = []
        all_cookies = await self._fetch_all_cookies(cdp)
        if include_all_domains:
            filtered_cookies = list(all_cookies)
        else:
            filtered_cookies = [
                c for c in all_cookies if domain_matches(str(c.get("domain") or ""), effective_domains)
            ]

        origins_out: list[dict[str, Any]] = []
        total_storage_bytes = 0
        if include_local_storage or include_session_storage:
            pages = await self._get_page_targets(cdp)
            seen_origins: set[str] = set()
            matched_tabs = 0
            for page in pages:
                tid = str(page.get("targetId") or "")
                purl = str(page.get("url") or "")
                origin = _origin_from_url(purl)
                if not tid or not origin:
                    continue
                if not include_all_domains and not domain_matches(origin, effective_domains):
                    continue
                matched_tabs += 1
                if origin in seen_origins:
                    continue
                seen_origins.add(origin)

                try:
                    sid = await cdp.attach_to_target(tid)
                    want_ls = "true" if include_local_storage else "false"
                    want_ss = "true" if include_session_storage else "false"
                    expr = (
                        "(() => {"
                        "const dump = (st) => { const o = {}; for (let i = 0; i < st.length; i++) {"
                        "const k = st.key(i); o[k] = st.getItem(k); } return o; };"
                        f"return {{ origin: window.location.origin, "
                        f"local_storage: {want_ls} ? dump(window.localStorage) : {{}}, "
                        f"session_storage: {want_ss} ? dump(window.sessionStorage) : {{}} }};"
                        "})()"
                    )
                    val = await self._auth_isolated_eval(cdp, sid, tid, expr)
                except Exception as exc:
                    warnings.append(f"Failed reading storage for {origin}: {exc}")
                    continue

                if not isinstance(val, dict):
                    continue
                raw_ls = val.get("local_storage") if isinstance(val.get("local_storage"), dict) else {}
                raw_ss = val.get("session_storage") if isinstance(val.get("session_storage"), dict) else {}
                ls_clean: dict[str, str] = {}
                ss_clean: dict[str, str] = {}
                origin_bytes = 0
                truncated = False

                for src, dst in ((raw_ls, ls_clean), (raw_ss, ss_clean)):
                    for k, v in src.items():
                        ks = str(k)
                        vs = "" if v is None else str(v)
                        entry_bytes = len(ks.encode("utf-8")) + len(vs.encode("utf-8"))
                        if (
                            origin_bytes + entry_bytes > MAX_ORIGIN_STORAGE_BYTES
                            or total_storage_bytes + entry_bytes > MAX_TOTAL_STORAGE_BYTES
                        ):
                            truncated = True
                            continue
                        dst[ks] = vs
                        origin_bytes += entry_bytes
                        total_storage_bytes += entry_bytes

                if truncated:
                    warnings.append(f"Storage for {origin} exceeded size cap; oversized entries skipped.")
                if ls_clean or ss_clean:
                    origins_out.append(
                        {
                            "origin": str(val.get("origin") or origin),
                            "local_storage": ls_clean,
                            "session_storage": ss_clean,
                        }
                    )

            if matched_tabs == 0 and not include_all_domains:
                warnings.append(
                    "No open browser tab matched target domains; cookies were salvaged, "
                    "but localStorage could not be read without an open tab."
                )

        if include_all_domains:
            inferred: list[str] = []
            for c in filtered_cookies:
                base = extract_base_domain(str(c.get("domain") or ""))
                if base and base not in inferred:
                    inferred.append(base)
                    if len(inferred) >= 50:
                        break
            for o in origins_out:
                base = extract_base_domain(str(o.get("origin") or ""))
                if base and base not in inferred and len(inferred) < 50:
                    inferred.append(base)
            effective_domains = inferred

        return {
            "ok": True,
            "site": effective_site,
            "active_url": active_url,
            "active_title": active_title,
            "domains": effective_domains,
            "cookie_count": len(filtered_cookies),
            "storage_origins": [o["origin"] for o in origins_out],
            "warnings": warnings,
            "payload": {
                "version": 1,
                "cookies": filtered_cookies,
                "origins": origins_out,
            },
        }

    async def import_auth_state(
        self,
        *,
        payload: dict[str, Any],
        site: str | None = None,
        url: str | None = None,
        open_site: bool = True,
        clear_existing: bool = False,
        wait_until: str = "settled",
    ) -> dict[str, Any]:
        """Inject salvaged cookies and origin web storage into Chrome via Pipe CDP."""
        if self.is_running and self.mode == "zero_cdp":
            return {
                "ok": False,
                "error_code": "zero_cdp_unsupported",
                "error": (
                    "Browser is running in zero_cdp mode (no Pipe CDP); switch to stealth_cdp "
                    "to inject saved credentials."
                ),
            }

        cdp = await self.ensure_started(mode="stealth_cdp", initial_url="about:blank")
        if cdp is None or not getattr(cdp, "is_connected", False):
            return {
                "ok": False,
                "error_code": "cdp_unavailable",
                "error": "Pipe CDP is not connected",
            }

        if not isinstance(payload, dict):
            return {"ok": False, "error_code": "invalid_payload", "error": "payload must be an object"}

        raw_cookies = payload.get("cookies") if isinstance(payload.get("cookies"), list) else []
        raw_origins = payload.get("origins") if isinstance(payload.get("origins"), list) else []
        warnings: list[str] = []

        target_url = normalize_site_url(url) if url else normalize_site_url(site)

        if clear_existing:
            clear_domains: list[str] = []
            for c in raw_cookies:
                if isinstance(c, dict) and c.get("domain"):
                    base = extract_base_domain(str(c["domain"]))
                    if base and base not in clear_domains:
                        clear_domains.append(base)
            if target_url:
                base = extract_base_domain(target_url)
                if base and base not in clear_domains:
                    clear_domains.append(base)
            if clear_domains:
                try:
                    existing_cookies = await self._fetch_all_cookies(cdp)
                    _tid, sid, _tinfo = await self._ensure_active_page_session(cdp)
                    for ec in existing_cookies:
                        cdom = str(ec.get("domain") or "")
                        cname = str(ec.get("name") or "")
                        if cname and domain_matches(cdom, clear_domains):
                            try:
                                await cdp.send(
                                    "Network.deleteCookies",
                                    {
                                        "name": cname,
                                        "domain": cdom,
                                        "path": str(ec.get("path") or "/"),
                                    },
                                    session_id=sid,
                                )
                            except Exception:
                                pass
                except Exception as exc:
                    warnings.append(f"clear_existing partial failure: {exc}")

        cleaned_cookies: list[dict[str, Any]] = []
        cookies_failed = 0
        for raw_c in raw_cookies:
            sanitized = _sanitize_cookie_for_set(raw_c)
            if sanitized is None:
                cookies_failed += 1
            else:
                cleaned_cookies.append(sanitized)

        cookies_applied = 0
        if cleaned_cookies:
            try:
                await cdp.send("Storage.setCookies", {"cookies": cleaned_cookies})
                cookies_applied = len(cleaned_cookies)
            except Exception as batch_exc:
                logger.debug("Batch Storage.setCookies failed (%s); falling back per cookie", batch_exc)
                for cookie_param in cleaned_cookies:
                    try:
                        await cdp.send("Storage.setCookies", {"cookies": [cookie_param]})
                        cookies_applied += 1
                    except Exception:
                        cookies_failed += 1
                if cookies_failed:
                    warnings.append(f"{cookies_failed} cookie(s) rejected by browser")

        applied_origins: list[str] = []
        for entry in raw_origins:
            if not isinstance(entry, dict):
                continue
            origin = _origin_from_url(str(entry.get("origin") or ""))
            ls_data = entry.get("local_storage") if isinstance(entry.get("local_storage"), dict) else {}
            ss_data = entry.get("session_storage") if isinstance(entry.get("session_storage"), dict) else {}
            if not origin or (not ls_data and not ss_data):
                continue

            try:
                tid, sid, tinfo = await self._ensure_active_page_session(cdp)
                cur_origin = _origin_from_url(str(tinfo.get("url") or ""))
                if cur_origin != origin:
                    for suffix in ("/favicon.ico", "/"):
                        nav_url = f"{origin}{suffix}"
                        await cdp.navigate(nav_url, session_id=sid)
                        self._clear_eval_worlds(session_id=str(sid))
                        await asyncio.sleep(0.35)
                        actual = await self._auth_isolated_eval(
                            cdp, sid, tid, "window.location.origin"
                        )
                        if actual == origin:
                            cur_origin = origin
                            break
                        cur_origin = str(actual or "")
                if cur_origin != origin:
                    warnings.append(
                        f"Skipped storage for {origin}: navigated document stayed at {cur_origin!r}"
                    )
                    continue

                ls_json = json.dumps(ls_data, ensure_ascii=False)
                ss_json = json.dumps(ss_data, ensure_ascii=False)
                set_expr = (
                    "(() => {"
                    f"const ls = {ls_json};"
                    f"const ss = {ss_json};"
                    "for (const [k, v] of Object.entries(ls)) { window.localStorage.setItem(k, String(v)); }"
                    "for (const [k, v] of Object.entries(ss)) { window.sessionStorage.setItem(k, String(v)); }"
                    "return window.location.origin;"
                    "})()"
                )
                await self._auth_isolated_eval(cdp, sid, tid, set_expr)
                applied_origins.append(origin)
            except Exception as exc:
                warnings.append(f"Failed applying storage for {origin}: {exc}")

        opened_url: str | None = None
        if open_site and target_url:
            open_res = await self.open_url(
                url=target_url,
                new_tab=False,
                mode="stealth_cdp",
                wait_until=wait_until,
            )
            opened_url = target_url
            bstate = open_res if isinstance(open_res, dict) else await self.get_browser_state()
        else:
            bstate = await self.get_browser_state()

        return {
            "ok": True,
            "cookies_applied": cookies_applied,
            "cookies_failed": cookies_failed,
            "storage_origins_applied": applied_origins,
            "opened_url": opened_url,
            "browser_state": {
                "url": bstate.get("url"),
                "title": bstate.get("title"),
                "running": bool(bstate.get("running", True)),
                "mode": str(bstate.get("mode") or self.mode),
            },
            "warnings": warnings,
        }
