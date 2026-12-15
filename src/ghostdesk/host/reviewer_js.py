"""Static JS expression review for `browser_eval` (split out of reviewer.py).

This module is the authoritative home of the `browser_eval` static JS
screen: `review_js_expression` plus the alias graph, masking, target
classification, destructuring / Reflect / Image / location / timer-string
helpers and every `_JS_*` regex constant. `SafetyReviewer` in
`reviewer.py` delegates to it (tool-level rules, lock state and the
injection guard stay there), and `reviewer.py` re-exports these names so
the original import surface is unchanged.

Positioning of the static JS screen in `review_js_expression`: it is
defence-in-depth, NOT a security boundary. A regex reviewer cannot prove
same-origin-ness or trace arbitrary JS data flow, so obfuscation beyond the
patterns below can still evade it. The real boundaries for `browser_eval`
are the per-environment `allow_js_eval` opt-in switch (default off), the
isolated-world execution track, and sandbox network isolation
(NetworkGuard / container egress firewall) — the static screen only adds a
conservative tripwire in front of those.

`ReviewDecision` and `IPV4_TOKEN_RE` stay authoritative in `reviewer.py`
and are imported at the bottom of this module (after every definition) to
avoid an import cycle in either entry order.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse


# ------------------------------------------------------------------
# Phase-3 `browser_eval` static JS review (conservative, regex-based)
# ------------------------------------------------------------------
# Boundary (deliberately conservative because a regex reviewer cannot prove
# same-origin-ness without the live page origin):
# * BLOCK any `document.cookie` / `cookie` bracket access, any
#   `cookieStore` token (Cookie Store API peer of document.cookie), and any
#   `localStorage`/`sessionStorage` token, whether read or written.
# * BLOCK any private / loopback / link-local / reserved literal anywhere in
#   the expression: 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 0/8,
#   `::1`, fe80::/10, fc00::/7, `::ffff:<v4>` mappings (dotted or hex
#   groups, bracketed or bare), integer-encoded IPv4 (8-digit hex /
#   9-10 digit decimal decoding to a blocked range -- in the global
#   scan judged only inside URL-shaped string literals (`://`/`//`),
#   in network-target classification judged on the target itself
#   (whole-integer or URL targets); pure numeric strings such as
#   `'2147483647'` and bare arithmetic tokens pass),
#   `localhost`
#   (+ subdomains), metadata/host aliases. Every network-call target
#   argument must be exactly one relative-path string literal; any suffix
#   expression after the literal (`.replace`/`.concat`/`+`/call/member/
#   ternary/index) is dynamic and blocked.
# * BLOCK network calls (`fetch(`, `new WebSocket(`, `new EventSource(`,
#   dynamic `import(`, `XMLHttpRequest.open(`, `sendBeacon(`) whose URL
#   argument is not a plain relative-path string literal (`/api/...`,
#   `./x`, `../x`, `?q`, `#f`, `api/x`). Decoded target values have
#   backslashes normalised to slashes before same-origin/relative
#   classification (R20: http(s) URL parsing treats `\` as `/`, so
#   `/\evil.com` reaches `//evil.com` cross-origin). For `XMLHttpRequest.open(method,
#   url)` the URL is the *second* argument (the first is the HTTP
#   method): a missing second argument, or a variable/template/
#   concatenated URL, is blocked as dynamic. The receiver variable
#   cannot be proven to be an XHR statically, so an unproven-receiver
#   `.open(` call is judged conservatively by its second argument —
#   except window-class receivers (`window`/`globalThis`/`self`/`top`/
#   `parent`/`opener`/`this`, incl. chains like `globalThis.window` and
#   the bare global `open(url)`), whose URL is the *first* argument and
#   takes priority: absolute/host-like/non-relative first arguments
#   are blocked there. Storage/DB receivers (`caches`/`indexedDB`/
#   `localStorage`/`sessionStorage` or tracked aliases) are whitelisted
#   before that classification, so `caches.open('v1')` and
#   `indexedDB.open('db')` pass (other `caches.*`/`indexedDB.*`
#   behaviour is outside this JS review surface), and a zero-argument
#   unproven-receiver `.open()` passes (XHR needs >=2 arguments, so a
#   zero-argument call cannot be XHR; e.g. `dialog.open()`).
#   Absolute `scheme://host/...` and `//host/...` URLs are blocked as unprovable /
#   non-same-origin, host-like `example.com/...` is blocked, and any
#   dynamic (variable/template/concatenated) target is blocked.
# * Pure computation and DOM-read expressions with no network call and no
#   cookie/storage/private literal are APPROVED.
# * Alias tracking (lightweight static dataflow): assignments of the
#   form `const|let|var NAME = document|window|globalThis|fetch|self|
#   top|parent|Function|eval` (incl. window-token chains like
#   `window.top`, window-member chains like `window.fetch` /
#   `globalThis.eval` whose leaf kind follows the final member name
#   (R20), and transitive `const b = a`) register NAME as that
#   base object. Transitive alias-of-alias assignments form a directed
#   graph (name -> RHS name/root) resolved per name by DFS with a
#   visited set to its root kind, so reverse-order chains of any depth
#   (`e=d; d=c; c=b; b=document`, and far deeper) resolve to the same
#   base as forward-order ones, and cycles terminate unresolved. Later
#   `NAME.cookie`, `NAME[...]`, `NAME(...)` (fetch/eval aliases),
#   `NAME.open(url)` (window aliases: URL is the FIRST argument, like
#   `window.open`) and `NAME.location...` are judged by the base
#   object's rules. Destructuring and control-flow aliases remain out
#   of scope for this screen (see `_js_alias_map`).
# * BLOCK any `document[...]` bracket access (and document aliases):
#   legit `browser_eval` snippets use dot access; computed document
#   keys exist almost exclusively to smuggle `cookie`/method lookups
#   past the dot patterns.
# * Window/global bracket access is judged by the member it points
#   at, in the `document[...]` framework's spirit: a DYNAMIC key --
#   string-literal concatenation (`window['doc'+'ument']`), a variable
#   or any other non-literal expression -- is blocked outright,
#   because the pointed-to member (document/fetch/eval/...) cannot be
#   proven statically. A single string-literal key is classified by
#   its pointed-to member (`window['fetch'](url)` takes the fetch
#   target rules, `window['document'].cookie` the cookie rule, ...).
#   False-positive surface: legitimate `browser_eval` snippets almost
#   never need computed window keys -- dot access (`window.fetch`) or
#   the bare global (`fetch`) expresses the same thing statically --
#   so computed keys cost the rare snippet that uses them. The
#   dynamic-key block applies only to window-class receivers
#   (`window`/`globalThis`/`self`/`top`/`parent`/`opener` and their
#   aliases/chains); `this` is literal-only, so a single-literal
#   `this['fetch']` still classifies by member while a dynamic
#   `this[key]` on an ordinary object passes.
# * BLOCK nested `eval(` / `new Function(` / bare `Function(` (and
#   eval-aliased calls): `browser_eval` itself already executes JS, so
#   a second-stage eval has no legitimate need here. A string-literal
#   first argument to `setTimeout`/`setInterval` is the same
#   code-as-string second stage and blocks under the nested-eval
#   rule; a function reference/binding first argument is judged by
#   the other rules alone. Destructuring an `eval`/`Function`/
#   `cookie`/`cookieStore`/`localStorage`/`sessionStorage` property
#   off `document`/`window`/`globalThis` (or an alias / window chain
#   rooted there) and `Reflect.get(<document-or-window base>,
#   '<cookie|storage|eval name>')` are the same accesses spelled
#   through those forms and block under the corresponding rule.
# * Masked-copy principle / three-copy caliber (false-positive
#   convergence): the pure keyword rules (the `document.cookie` dot
#   token, the bare `cookieStore` token, document-alias `.cookie`,
#   and the bare `localStorage`/`sessionStorage` tokens) run
#   against a keyword-masked copy whose string-literal contents
#   and comments are blanked out, so merely *mentioning* those
#   words in a string (`el.textContent.includes('localStorage')`)
#   or a comment no longer blocks. Every structural rule --
#   bracket access `document['cookie']`, network-target string
#   classification, alias RHS parsing, nested-eval / timer-string /
#   destructuring / Reflect forms, `navigator['sendBeacon']`
#   member calls, `setAttribute` carrier loads,
#   `getOwnPropertyDescriptor` name reads, private literals inside
#   strings -- runs against the comment-masked copy (comments
#   blanked, strings intact), because there the string content
#   itself is the statically judged position while comment
#   insertions (`fetch/*x*/(...)`) collapse to whitespace instead
#   of breaking the call shape. All string-literal value paths
#   decode standard JS escapes (`\xNN`, `\uNNNN`, ...) before
#   classification. Template-literal interpolations (`${...}`)
#   are code, not literal content, and stay visible in the
#   keyword-masked copy.
# * `new Image(...).src = <rhs>` (directly or via a variable assigned
#   from `new Image(...)`), `document.createElement('img').src = <rhs>`
#   and `document.createElement('script').src = <rhs>` (directly or
#   via a variable assigned from the same `createElement` call --
#   a script element's `src` is a code load, judged exactly like the
#   img form), `location.href = <rhs>`, bare
#   `location = <rhs>`, and `location.assign/replace(<url>)` judge the
#   assigned/first-argument value with the same target rules as
#   `fetch`: exactly one plain relative-path (or `data:`) string
#   literal passes; absolute/host-like/private/dynamic values block.
#   For location sinks specifically, a decoded value starting with
#   `javascript:` or `data:text/html` additionally blocks under
#   `js_eval_non_same_origin_network` (R20; the existing location
#   absolute-URL rule code), while other `data:` values keep the
#   fetch classification.
#   `el.setAttribute('src'|'href'|'icon', <rhs>)` takes the same
#   target rules (the receiver element type is unprovable, so a
#   carrier attribute with an absolute/dynamic value blocks whole).
# This is a static screen, not a JS parser: obfuscation beyond these
# patterns (string concat tricks, `.constructor` reaches, renamed
# globals fetched indirectly...) can still evade it, which is why
# `browser_eval` additionally requires the per-env `allow_js_eval`
# opt-in at both host and sandbox layers, defaults to an isolated
# world, and runs inside the network-isolated sandbox. The static
# screen is defence-in-depth only — never treat it as the boundary.

_JS_COOKIE_DOT_RE = re.compile(r"\bdocument\s*\.\s*cookie\b", re.IGNORECASE)
_JS_COOKIE_BRACKET_RE = re.compile(
    r"\bdocument\s*\[\s*['\"`](?:cookie)['\"`]\s*\]", re.IGNORECASE
)
# Cookie Store API (`navigator.cookieStore`, `cookieStore.get(...)`,
# `document.cookieStore`, bracket form) is document.cookie's peer.
_JS_COOKIE_STORE_RE = re.compile(r"\bcookieStore\b", re.IGNORECASE)
_JS_COOKIE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("js_eval_cookie_access", _JS_COOKIE_DOT_RE),
    ("js_eval_cookie_access", _JS_COOKIE_BRACKET_RE),
    ("js_eval_cookie_access", _JS_COOKIE_STORE_RE),
)
_JS_STORAGE_RE = re.compile(r"\b(?:localStorage|sessionStorage)\b")
_JS_PRIVATE_HOSTNAMES = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata",
        "host.docker.internal",
        "host.containers.internal",
    }
)
_JS_NETWORK_CALL_RE = re.compile(
    r"\b(fetch|sendBeacon|WebSocket|EventSource)\s*\("
    r"|\bnew\s+(WebSocket|XMLHttpRequest)\s*\("
    r"|\.\s*open\s*\("
    r"|(?<![\w$.])(open|import)\s*\(",
    re.IGNORECASE,
)
# Nested-eval tripwires: `browser_eval` itself already runs JS, so a
# second-stage eval/Function constructor has no legitimate need here.
_JS_NESTED_EVAL_RE = re.compile(r"\beval\s*\(")
_JS_NEW_FUNCTION_RE = re.compile(r"\bnew\s+Function\s*\(")
_JS_BARE_FUNCTION_RE = re.compile(r"(?<![\w$.])Function\s*\(")
# Alias assignments: `NAME = <base>` where <base> is used bare (not a
# member/call/index expression). The lookbehind keeps `obj.NAME = ...`
# property writes out; `==` cannot match because the RHS group must
# follow the single `=` immediately (modulo whitespace).
_JS_ALIAS_ASSIGN_RE = re.compile(
    r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*"
    r"(document|globalThis|window|fetch|self|top|parent|opener|Function|eval"
    r"|caches|indexedDB|localStorage|sessionStorage)\b"
    r"(?![\s]*[.\[(])"
)
# Window-member alias assignments (R20): `NAME = window.fetch` /
# `globalThis.eval` / `window.Function` (incl. repeated window tokens
# like `window.window.fetch`) register NAME with the leaf member's
# kind, so `const f = window.fetch; f(url)` takes the fetch target
# rules exactly like `const f = fetch`. The trailing lookahead keeps
# member/call results (`window.fetch.something`, `window.fetch()`)
# from registering as the bare member.
_JS_WINDOW_MEMBER_ASSIGN_RE = re.compile(
    r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:(?:window|globalThis|self|top|parent|opener)"
    r"(?:\s*\.\s*(?:window|globalThis|self|top|parent|opener))*)\s*\.\s*"
    r"(fetch|eval|Function)\b(?![\s]*[.(])"
)
# Bare single-segment filename extensions (R20): a target like
# `data.json` (no slash, one dotted extension) is a plain filename
# segment resolved against the page path, not a host. A trailing
# label outside this set (e.g. `example.com`) keeps the host-like
# block. Unknown-extension dotted bare segments stay conservative.
_JS_BARE_FILENAME_EXTENSIONS = frozenset({
    "json", "html", "htm", "xhtml", "txt", "xml", "css", "js", "mjs",
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp",
    "tif", "tiff", "pdf", "zip", "gz", "tar", "rar", "7z", "mp3", "mp4",
    "webm", "ogg", "wav", "mov", "csv", "md", "wasm", "woff", "woff2",
    "ttf", "otf", "eot", "php", "asp", "aspx", "jsp", "log",
})
_JS_WINDOW_CHAIN_ASSIGN_RE = re.compile(
    r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:(?:window|globalThis|self|top|parent|opener)(?:\s*\.\s*(?:window|globalThis|self|top|parent|opener))+)\b"
)
_JS_ALIAS_REF_ASSIGN_RE = re.compile(
    r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*(?:[;,\n]|$)"
)
_JS_IMAGE_ASSIGN_RE = re.compile(
    r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*new\s+Image\s*\("
)
_JS_RESERVED_ALIAS_NAMES = frozenset(
    {
        "document", "window", "globalThis", "fetch", "self", "top", "parent",
        "opener", "Function", "eval", "caches", "indexedDB",
        "localStorage", "sessionStorage",
    }
)
# `setAttribute` network-carrier attribute names (R19): the receiver
# element type cannot be proven statically, so these take the
# Image.src target rules (absolute/private/dynamic block, relative pass).
_JS_SET_ATTRIBUTE_NETWORK_ATTRS = frozenset({"src", "href", "icon"})

def _ip_blocked(ip: Any) -> bool:
    """True for private/loopback/link-local/reserved/unspecified/multicast IPs.

    IPv4-mapped / 6to4 IPv6 wrappers are judged by the embedded IPv4
    address, so `::ffff:8.8.8.8` (public) is not flagged while
    `::ffff:192.168.0.1` / `::ffff:c0a8:1` (private) are.
    """
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    else:
        sixto4 = getattr(ip, "sixtofour", None)
        if sixto4 is not None:
            ip = sixto4
    if isinstance(ip, ipaddress.IPv6Address):
        for net in ("fe80::/10", "fc00::/7", "::1/128", "::/128"):
            try:
                if ip in ipaddress.ip_network(net):
                    return True
            except ValueError:
                pass
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )

def _is_private_ip_literal(token: str) -> bool:
    """True for private/loopback/link-local/reserved/unspecified IP literals (pure)."""
    try:
        ip = ipaddress.ip_address(str(token).strip().strip("[]"))
    except ValueError:
        return False
    return _ip_blocked(ip)

_JS_IPV6_TOKEN_RE = re.compile(
    r"(?:[0-9a-fA-F]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4})*)(?![0-9A-Fa-f:.])"
)
_JS_HEX_IPV4_RE = re.compile(r"\b0[xX]([0-9a-fA-F]{8})\b")
_JS_DEC_IPV4_RE = re.compile(r"(?<![\w.])([1-9]\d{8,9})(?![\w.])")

def _js_normalize_optional_chaining(expression: str) -> str:
    """Return a copy with optional chaining lowered to plain access/call.

    `?.[` -> `[`, `?.(` -> `(` (optional call, e.g. `fetch?.(...)`), and
    remaining `?.` -> `.` (e.g. `document?.cookie`, `window?.open(...)`),
    so the existing cookie/storage/network rules see through `?.`.
    """
    return (
        str(expression or "")
        .replace("?.[", "[")
        .replace("?.(", "(")
        .replace("?.", ".")
    )

def _js_decode_escape(text: str, i: int) -> tuple[str, int]:
    """Decode the JS escape at backslash index `i`; return `(char, next_i)` (pure).

    Standard escapes (`\\xNN`, `\\uNNNN`, `\\u{...}`, `\\n`, `\\r`, `\\t`,
    `\\b`, `\\f`, `\\v`, `\\0`, quote/backslash/slash and other single-char
    escapes, line continuations) decode to the character JS would
    produce, so target/member classification sees e.g. `https\\x3a//`
    as `https://`. Invalid `\\x`/`\\u` sequences (a JS syntax error)
    fall back to the literal escape letter.
    """
    n = len(text)
    if i + 1 >= n:
        return ("\\", n)
    nxt = text[i + 1]
    if nxt == "x":
        hexpart = text[i + 2 : i + 4]
        if len(hexpart) == 2 and all(c in "0123456789abcdefABCDEF" for c in hexpart):
            return (chr(int(hexpart, 16)), i + 4)
        return ("x", i + 2)
    if nxt == "u":
        if i + 2 < n and text[i + 2] == "{":
            end = text.find("}", i + 3)
            if end != -1:
                hexpart = text[i + 3 : end]
                if hexpart and all(c in "0123456789abcdefABCDEF" for c in hexpart):
                    codepoint = int(hexpart, 16)
                    if codepoint <= 0x10FFFF:
                        return (chr(codepoint), end + 1)
                return ("", end + 1)
            return ("u", i + 2)
        hexpart = text[i + 2 : i + 6]
        if len(hexpart) == 4 and all(c in "0123456789abcdefABCDEF" for c in hexpart):
            return (chr(int(hexpart, 16)), i + 6)
        return ("u", i + 2)
    simple = {
        "n": "\n", "r": "\r", "t": "\t", "b": "\b",
        "f": "\f", "v": "\v", "0": "\0",
    }
    if nxt in simple:
        if nxt == "0" and i + 2 < n and text[i + 2].isdigit():
            # Legacy octal-ish sequence: value is not a judgable char.
            return ("0", i + 2)
        return (simple[nxt], i + 2)
    if nxt == "\n":
        return ("", i + 2)
    if nxt == "\r":
        return ("", i + 3 if i + 2 < n and text[i + 2] == "\n" else i + 2)
    return (nxt, i + 2)

def _js_regex_literal_end(text: str, i: int) -> int | None:
    """End index (just past flags) of the regex literal opening at `i` (pure).

    `text[i]` must be `/`. Backslash escapes and `[...]` character
    classes are respected, so a `/` inside a class does not close the
    literal. Returns `None` for an unterminated literal (newline or
    end of text), in which case the caller treats the slash as an
    ordinary division operator.
    """
    n = len(text)
    j = i + 1
    in_class = False
    while j < n:
        ch = text[j]
        if ch in ("\n", "\r"):
            return None
        if ch == "\\":
            j += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            j += 1
            continue
        if ch == "[":
            in_class = True
            j += 1
            continue
        if ch == "/":
            j += 1
            while j < n and ("a" <= text[j] <= "z" or "A" <= text[j] <= "Z"):
                j += 1
            return j
        j += 1
    return None

_JS_REGEX_ALLOWED_KEYWORDS = frozenset({
    "return", "typeof", "case", "delete", "void", "in", "of", "instanceof",
    "new", "do", "else", "yield", "await", "throw", "extends",
})

def _js_regex_literal_starts(text: str) -> set[int]:
    """Indices where a regex literal starts in `text` (pure, forward scan).

    A `/` begins a regex literal only where the previous significant
    token can precede an expression (start of text, an operator or
    punctuation other than `)`/`]`/`.`/`++`/`--`, or a keyword such
    as `return`); after an identifier, number, string, template or
    regex literal it is division. Strings, template literal segments
    (with `${...}` interpolations scanned as code), comments and
    earlier regex literals are tracked with a small frame stack, so
    `/*` or `//` inside a regex body is never mistaken for a comment
    start and a division slash is never mistaken for a regex start.
    This is a lexical heuristic for comment masking, not a parser.
    """
    starts: set[int] = set()
    n = len(text)
    # prev significant token: (kind, value); kind in
    # start|ident|number|string|template|regex|punct
    prev: tuple[str, str] | None = None

    def _regex_allowed() -> bool:
        if prev is None:
            return True
        kind, value = prev
        if kind == "ident":
            return value in _JS_REGEX_ALLOWED_KEYWORDS
        if kind in ("number", "string", "template", "regex"):
            return False
        return value not in (")", "]", ".", "++", "--")

    i = 0
    state = "code"  # code | string | template
    quote = ""
    # Frames: ["template"] or ["interp", depth]. A template frame is
    # pushed on entering a template literal and popped on its closing
    # backtick; an interp frame tracks `${...}` brace depth.
    stack: list[list[Any]] = []
    while i < n:
        ch = text[i]
        if state == "string":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                state = "code"
                prev = ("string", "")
                i += 1
                continue
            if ch in ("\n", "\r") and quote in ("'", '"'):
                state = "code"
                prev = ("string", "")
                continue
            i += 1
            continue
        if state == "template":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                state = "code"
                prev = ("template", "")
                if stack and stack[-1][0] == "template":
                    stack.pop()
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                stack.append(["interp", 1])
                state = "code"
                prev = ("punct", "{")
                i += 2
                continue
            i += 1
            continue
        # Code state (top level or inside a template interpolation).
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch in ("'", '"'):
            quote = ch
            state = "string"
            i += 1
            continue
        if ch == "`":
            stack.append(["template"])
            state = "template"
            i += 1
            continue
        if stack and stack[-1][0] == "interp" and ch in "{}":
            if ch == "{":
                stack[-1][1] += 1
                prev = ("punct", "{")
            else:
                stack[-1][1] -= 1
                if stack[-1][1] == 0:
                    stack.pop()
                    state = "template"
                    i += 1
                    continue
                prev = ("punct", "}")
            i += 1
            continue
        if ch == "/":
            if _regex_allowed():
                end = _js_regex_literal_end(text, i)
                if end is not None:
                    starts.add(i)
                    prev = ("regex", "")
                    i = end
                    continue
            prev = ("punct", "/")
            i += 2 if i + 1 < n and text[i + 1] == "=" else 1
            continue
        if ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            prev = ("ident", text[i:j])
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_."):
                j += 1
            prev = ("number", "")
            i = j
            continue
        if ch == "." and text[i : i + 3] == "...":
            prev = ("punct", "...")
            i += 3
            continue
        if ch in "+-" and i + 1 < n and text[i + 1] == ch:
            prev = ("punct", ch * 2)
            i += 2
            continue
        prev = ("punct", ch)
        i += 1
    return starts

def _js_string_literal_contents(text: str) -> list[str]:
    """Return contents of single/double/backtick literals in `text` (pure).

    Template interpolations (`${...}`) are code, not literal content, and
    are skipped so a bare integer inside `${...}` is not mistaken for a
    string-encoded address.
    """
    contents: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        quote = text[i]
        if quote not in ("'", '"', "`"):
            i += 1
            continue
        i += 1
        buf: list[str] = []
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                decoded, i = _js_decode_escape(text, i)
                buf.append(decoded)
                continue
            if quote == "`" and ch == "$" and i + 1 < n and text[i + 1] == "{":
                depth = 1
                i += 2
                while i < n and depth > 0:
                    if text[i] == "{":
                        depth += 1
                    elif text[i] == "}":
                        depth -= 1
                    i += 1
                continue
            if ch == quote:
                i += 1
                break
            buf.append(ch)
            i += 1
        contents.append("".join(buf))
    return contents

def _js_integer_ip_hit(text: str) -> str | None:
    """Return an integer-encoded private IPv4 token in `text`, if any (pure)."""
    for hx in _JS_HEX_IPV4_RE.findall(text):
        try:
            ip = ipaddress.IPv4Address(int(hx, 16))
        except ValueError:
            continue
        if _ip_blocked(ip):
            return f"0x{hx}"
    for dec in _JS_DEC_IPV4_RE.findall(text):
        value = int(dec)
        if value > 0xFFFFFFFF:
            continue
        ip = ipaddress.IPv4Address(value)
        if _ip_blocked(ip):
            return dec
    return None

def _js_private_literal_hit(expression: str) -> str | None:
    """Return the first private/loopback literal token in `expression`, if any (pure-ish)."""
    for token in IPV4_TOKEN_RE.findall(expression):
        ip_part = token.split(":")[0]
        if _is_private_ip_literal(ip_part):
            return token
    # Bracketed IPv6 forms (`[::1]`, `[fe80::1]`, `http://[fd00::1]/...`)
    # and bare IPv6 literals (fe80::/10, fc00::/7, ::ffff:<v4 mapped> in
    # dotted or hex-group form). Candidates that do not parse as an IP
    # (times, `a:b:c` labels) are skipped.
    for bracketed in re.findall(r"\[([0-9A-Fa-f:.]{2,64})\]", expression):
        if _is_private_ip_literal(bracketed):
            return bracketed
    for token in _JS_IPV6_TOKEN_RE.findall(expression):
        if _is_private_ip_literal(token):
            return token
    m = re.search(r"\[::1\]|(?:^|[^\w:])(::1)(?:[^\w:]|$)", expression)
    if m:
        return "::1"
    # Integer-encoded IPv4 forms: 8-digit hex (`0xc0a80001`) and 9-10
    # digit decimal (`3232235521`). R19 convergence: in this global scan
    # they decode only inside URL-shaped string literals (containing
    # `://` or starting `//`); a pure numeric/hex string such as
    # `'2147483647'` and bare arithmetic (`2147483647 + x`) pass.
    # Network-target contexts keep the full decode: target
    # classification (`_classify_js_network_target` / the raw-target
    # checks in the network/open rules) applies `_js_integer_ip_hit`
    # to the target itself, whole-integer or in a URL.
    for literal in _js_string_literal_contents(expression):
        for token in IPV4_TOKEN_RE.findall(literal):
            if _is_private_ip_literal(token.split(":")[0]):
                return token
        stripped = literal.strip()
        if "://" not in stripped and not stripped.startswith("//"):
            continue
        int_hit = _js_integer_ip_hit(literal)
        if int_hit is not None:
            return int_hit
    for host in re.findall(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost", expression, flags=re.IGNORECASE):
        low = str(host).strip().lower().rstrip(".")
        if low in _JS_PRIVATE_HOSTNAMES or low.endswith(".localhost"):
            return low
        # Host-like tokens that are bare private hostnames without a TLD path.
        if low == "localhost":
            return low
    return None

def _js_string_literal_at(text: str) -> tuple[str, int] | None:
    """Parse a leading single/double-quoted literal; return `(value, end_index)` (pure)."""
    if not text or text[0] not in ("'", '"'):
        return None
    quote = text[0]
    out: list[str] = []
    i = 1
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            decoded, i = _js_decode_escape(text, i)
            out.append(decoded)
            continue
        if ch == quote:
            return ("".join(out), i + 1)
        out.append(ch)
        i += 1
    return None

def _js_exact_string_literal_value(text: str) -> str | None:
    """Value of `text` iff it is exactly one '...'/"..."/`...` literal (pure).

    A template with `${...}` interpolation is code, not a plain literal,
    and concatenated/transformed text (`'a' + 'b'`, `'a'.x`) is not an
    exact literal either: both return `None` (dynamic key).
    """
    raw = str(text or "").strip()
    if len(raw) < 2 or raw[0] not in ("'", '"', "`"):
        return None
    quote = raw[0]
    out: list[str] = []
    i = 1
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            decoded, i = _js_decode_escape(raw, i)
            out.append(decoded)
            continue
        if quote == "`" and ch == "$" and i + 1 < len(raw) and raw[i + 1] == "{":
            return None
        if ch == quote:
            if raw[i + 1 :].strip():
                return None
            return "".join(out)
        out.append(ch)
        i += 1
    return None

def _js_bracket_span(expr: str, bracket_idx: int) -> tuple[str, int] | None:
    """Inner text and end index (just past `]`) of the bracket at `bracket_idx` (pure).

    String/template literals are respected, so a `]` inside a quoted key
    does not close the bracket; nested `[...]` pairs are depth-counted.
    Returns `None` for an unterminated bracket.
    """
    depth = 0
    quote: str | None = None
    escaped = False
    i = bracket_idx
    while i < len(expr):
        ch = expr[i]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return (expr[bracket_idx + 1 : i], i + 1)
        i += 1
    return None

def _js_normalize_window_bracket_access(expr: str,
    window_bases: frozenset[str],
    dynamic_bases: frozenset[str] | None = None,
) -> tuple[str, str | None]:
    """Lower single-literal window bracket access to the bare member (pure-ish).

    For window-class receivers (`window`, `globalThis`, `self`, `top`,
    `parent`, `opener`, `this`, window aliases, and dot-chains rooted
    at one of them such as `globalThis.window`): a bracket key that is
    exactly one string literal naming a JS identifier is rewritten to
    that bare member (`window['fetch']` -> `fetch`, so the fetch /
    cookie / eval / storage rules below classify the call by what it
    points at). Any other key -- string concatenation
    (`window['doc'+'ument']`), a variable, a template interpolation,
    any expression -- is dynamic: this returns the original text plus
    the offending access snippet for the caller to block, but only
    when the receiver chain contains a `dynamic_bases` token (by
    default all of `window_bases`). R19: `this` is literal-only --
    `this['fetch']` still lowers for classification, while a dynamic
    `this[key]` on an ordinary object passes untouched. Legitimate
    `browser_eval` almost never needs a computed window key (dot or
    bare-global access says the same thing statically), which is the
    false-positive surface this trades against unprovable members.
    Single literals that are not identifiers (e.g. `'foo-bar'`) name no
    statically judgable sink and are left untouched.
    """
    bases = sorted(window_bases, key=len, reverse=True)
    if not bases:
        return (expr, None)
    dynamic = window_bases if dynamic_bases is None else dynamic_bases
    alt = "|".join(re.escape(b) for b in bases)
    chain_re = re.compile(rf"(?<![\w$.])(?:{alt})(?:\s*\.\s*(?:{alt}))*\s*\[")
    cur = expr
    for _ in range(8):
        replacements: list[tuple[int, int, str]] = []
        for m in chain_re.finditer(cur):
            chain_tokens = re.findall(r"[A-Za-z_$][\w$]*", cur[m.start() : m.end()])
            is_dynamic_base = any(tok in dynamic for tok in chain_tokens)
            span = _js_bracket_span(cur, m.end() - 1)
            if span is None:
                if not is_dynamic_base:
                    continue
                return (expr, cur[m.start() : m.end() + 24])
            inner, end = span
            value = _js_exact_string_literal_value(inner)
            if value is None:
                if not is_dynamic_base:
                    continue
                return (expr, cur[m.start() : end])
            if re.fullmatch(r"[A-Za-z_$][\w$]*", value):
                replacements.append((m.start(), end, value))
        if not replacements:
            break
        for start, end, value in reversed(replacements):
            cur = cur[:start] + value + cur[end:]
    return (cur, None)

def _js_split_call_args(text: str) -> list[str]:
    """Split a JS call argument list (text just after `(`) on top-level commas (pure).

    String/template literals and nested `()[]{}` are respected so commas
    inside them do not split. Unterminated calls return the arguments
    collected so far; callers judge each raw argument conservatively.
    """
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in text:
        if quote is not None:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            if ch == ")" and depth == 0:
                args.append("".join(buf).strip())
                return args
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail or args:
        args.append(tail)
    return args

def _js_alias_map(expr: str) -> dict[str, str]:
    """Map alias names to base kind ('document'|'window'|'fetch'|'eval'|'storage').

    Lightweight static dataflow over simple assignments in the (already
    optional-chaining-normalised, comment-masked) expression, modelled
    as a directed graph: each assignment is an edge `name -> RHS`, where
    the RHS is either a root token (`document`/`fetch`/`window`/
    `globalThis`/`self`/`top`/`parent`/`opener`/`Function`/`eval`/
    `caches`/`localStorage`/`sessionStorage`, incl. window-token chains
    like `w = window.top`) or another alias name (`b = a`). Storage
    roots (R19) only feed the `caches.open(...)` receiver whitelist.
    Every alias name is resolved to its root kind by DFS following RHS
    edges with a visited set (memoised across names, so total work is
    linear in the number of assignments): a reverse-order chain of ANY
    depth -- `e=d; d=c; c=b; b=document`, 20 hops or 200 -- resolves to
    the same root as the forward-order chain, while a cycle
    (`a=b; b=a`) terminates unresolved instead of looping. Later
    assignments overwrite earlier ones for the same name (edges are
    collected in textual order). This is a screen, not a parser:
    control flow, destructuring and indirect global fetches are out
    of scope.
    """
    root_kind = {
        "document": "document",
        "fetch": "fetch",
        "Function": "eval",
        "eval": "eval",
        "window": "window",
        "globalThis": "window",
        "self": "window",
        "top": "window",
        "parent": "window",
        "opener": "window",
        "caches": "storage",
        "indexedDB": "storage",
        "localStorage": "storage",
        "sessionStorage": "storage",
    }
    # Collect all three assignment shapes in textual order so a later
    # assignment to a name overwrites an earlier one regardless of
    # shape. Direct-base and bare-ref matches can describe the same
    # assignment (`b=document` matches both); both record the same
    # edge, so duplicates are harmless.
    assignments: list[tuple[int, str, str]] = []
    for m in _JS_ALIAS_ASSIGN_RE.finditer(expr):
        assignments.append((m.start(), m.group(1), m.group(2)))
    for m in _JS_WINDOW_CHAIN_ASSIGN_RE.finditer(expr):
        assignments.append((m.start(), m.group(1), "window"))
    # Window-member assignments (R20): the leaf member name is the
    # root (`window.fetch` -> fetch kind, `globalThis.eval` -> eval).
    for m in _JS_WINDOW_MEMBER_ASSIGN_RE.finditer(expr):
        assignments.append((m.start(), m.group(1), m.group(2)))
    for m in _JS_ALIAS_REF_ASSIGN_RE.finditer(expr):
        assignments.append((m.start(), m.group(1), m.group(2)))
    assignments.sort(key=lambda item: item[0])
    edges: dict[str, str] = {}
    for _pos, lhs, rhs in assignments:
        if lhs and lhs not in _JS_RESERVED_ALIAS_NAMES:
            edges[lhs] = rhs
    # DFS each name to its root with a visited set; memoised results
    # (including unresolved cycle members) make the whole resolution
    # linear rather than one walk per name.
    memo: dict[str, str | None] = {}
    for name in edges:
        if name in memo:
            continue
        path: list[str] = []
        seen: set[str] = set()
        result: str | None = None
        cur = name
        while True:
            if cur in memo:
                result = memo[cur]
                break
            if cur in seen:
                # Cycle with no root reached: unresolved.
                result = None
                break
            rhs = edges.get(cur)
            if rhs is None:
                result = root_kind.get(cur)
                break
            seen.add(cur)
            path.append(cur)
            if rhs in root_kind:
                result = root_kind[rhs]
                break
            cur = rhs
        for node in path:
            memo[node] = result
    return {name: kind for name, kind in memo.items() if kind is not None}

def _js_assignment_rhs(expr: str, start: int) -> str:
    """Return the RHS text after an assignment operator at `start` (pure).

    Scans until a top-level `;`/newline or an unmatched closer (which
    belongs to an enclosing construct); string/template literals and
    nested brackets are respected, mirroring `_js_split_call_args`.
    """
    depth = 0
    quote: str | None = None
    escaped = False
    i = start
    while i < len(expr):
        ch = expr[i]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ";\n":
            break
        i += 1
    return expr[start:i].strip()

def _js_location_scheme_violation(raw_target: str, rule_label: str) -> ReviewDecision | None:
    """Block `javascript:` / `data:text/html` location targets (R20, pure-ish).

    Only an exact leading string literal is judged here (dynamic or
    concatenated right-hand sides already block as dynamic targets in
    `_judge_js_target_expression`). The decoded value is probed with
    ASCII whitespace/control characters removed and lower-cased, so
    leading-space or tab-obfuscated schemes (`' java\\tscript:...'`)
    cannot slip past a plain prefix check. The rule code is the
    existing location absolute-URL code
    (`js_eval_non_same_origin_network`), matching
    `location.href='https://evil.example/'`.
    """
    raw = str(raw_target or "").strip()
    if not raw.startswith(("'", '"')):
        return None
    parsed = _js_string_literal_at(raw)
    if parsed is None:
        return None
    decoded, _end = parsed
    probe = "".join(ch for ch in decoded.lower() if ord(ch) > 0x20)
    if probe.startswith("javascript:") or probe.startswith("data:text/html"):
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=(
                f"browser_eval navigation call {rule_label} targets "
                f"script-bearing scheme {decoded[:40]!r}; "
                "`javascript:` and `data:text/html` navigation targets are blocked"
            ),
            rule_id="js_eval_non_same_origin_network",
            steering_prompt=(
                "Navigate with a plain relative-path literal (e.g. "
                "location.assign('/ok')) or the normal navigation tools; "
                "`javascript:` URLs and `data:text/html` pages are blocked."
            ),
        )
    return None

def _judge_js_target_expression(raw_target: str, rule_label: str) -> ReviewDecision | None:
    """Judge one raw target expression with the fetch target rules.

    `None` means an allowed plain relative-path (or `data:`) literal,
    exactly as `_classify_js_network_target` decides for `fetch(...)`.
    """
    raw = str(raw_target or "").strip()
    int_hit = _js_integer_ip_hit(raw)
    if int_hit is not None:
        return ReviewDecision(
            verdict="block",
            risk_level="critical",
            reason=f"browser_eval network call {rule_label} targets private/loopback integer-encoded host {int_hit!r}",
            rule_id="js_eval_private_target",
        )

    def _dynamic(reason: str) -> ReviewDecision:
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=reason,
            rule_id="js_eval_dynamic_network_target",
            steering_prompt=(
                "Pass network targets as exactly one plain relative-path "
                "string literal (e.g. fetch('/api/...')), or use the "
                "zero-JS track. Dynamic, concatenated, transformed or "
                "variable targets are blocked."
            ),
        )

    if not raw.startswith(("'", '"')):
        return _dynamic(
            f"browser_eval network call {rule_label} has a non-literal/dynamic target; "
            "same-origin cannot be proven statically"
        )
    parsed = _js_string_literal_at(raw)
    if parsed is None:
        return _dynamic(f"browser_eval network call {rule_label} target literal is unterminated")
    target, end = parsed
    if raw[end:].strip():
        return _dynamic(
            f"browser_eval network call {rule_label} target is not exactly one "
            f"relative-path literal ({raw[end:].strip()[:40]!r} after the literal); "
            "transformed/concatenated targets are blocked"
        )
    return _classify_js_network_target(target, rule_label)

def _js_mask_comments(expression: str) -> str:
    """Blank `//` and `/* */` comment contents, preserving length (pure).

    Three-copy caliber (R19): this comment-masked copy is the
    structural text for network/eval/Function/timer/bracket/
    setAttribute/descriptor rules (comment insertions such as
    `fetch/*x*/(...)` or `eval/*x*/(...)` collapse to whitespace);
    string-literal contents stay verbatim so string-target rules
    judge them where they stand. The keyword masked copy
    (`_js_mask_strings_and_comments`, strings also blanked) feeds
    only the pure keyword rules. Newlines are kept; template
    `${...}` interpolations are code (comments there blank too).
    Regex literals are recognised lexically (R20, see
    `_js_regex_literal_starts`): `//`/`/*` inside a regex body no
    longer blanks the rest of the line, so code after the regex
    stays visible to every rule. Division slashes are not regex
    starts. Defence-in-depth only, never the boundary.
    """
    text = str(expression or "")
    chars = list(text)
    n = len(text)
    regex_starts = _js_regex_literal_starts(text)

    def _blank(j: int) -> None:
        if chars[j] not in ("\n", "\r"):
            chars[j] = " "

    i = 0
    state = "code"  # code | string | template
    quote = ""
    interp_depths: list[int] = []
    while i < n:
        ch = text[i]
        if state == "string":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                state = "code"
            i += 1
            continue
        if state == "template":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                state = "code"
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                interp_depths.append(1)
                state = "code"
                i += 2
                continue
            i += 1
            continue
        # Code state (top level or inside a template interpolation).
        if ch == "/" and i in regex_starts:
            # Regex literal: consume atomically (never a comment).
            end = _js_regex_literal_end(text, i)
            if end is not None:
                i = end
                continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in ("\n", "\r"):
                _blank(i)
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            _blank(i)
            _blank(i + 1)
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    _blank(i)
                    _blank(i + 1)
                    i += 2
                    break
                _blank(i)
                i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            state = "string"
            i += 1
            continue
        if ch == "`":
            state = "template"
            i += 1
            continue
        if interp_depths:
            if ch == "{":
                interp_depths[-1] += 1
            elif ch == "}":
                interp_depths[-1] -= 1
                if interp_depths[-1] == 0:
                    interp_depths.pop()
                    state = "template"
            i += 1
            continue
        i += 1
    return "".join(chars)

def _js_mask_strings_and_comments(expression: str) -> str:
    """Blank string-literal contents and comments, preserving length (pure).

    Masked-copy principle (R16/R19 three-copy caliber): this copy
    feeds ONLY the pure keyword rules (document.cookie dot token,
    cookieStore token, alias `.cookie`, storage tokens) so a word
    merely mentioned in a string or comment cannot trip them.
    Structural rules run on the comment-masked copy (comments
    blanked, strings intact), where string content itself is the
    statically judged position. Quotes themselves and newlines
    are kept;
    template-literal literal segments are blanked but `${...}`
    interpolations are code and stay verbatim. Regex literal bodies
    are blanked like string contents (R20; their starts come from
    the same lexical scan as `_js_mask_comments`, so a `/*`/`//`
    inside a regex neither starts a comment here nor hides the code
    that follows the regex).
    """
    text = str(expression or "")
    chars = list(text)
    n = len(text)
    regex_starts = _js_regex_literal_starts(text)

    def _blank(j: int) -> None:
        if chars[j] not in ("\n", "\r"):
            chars[j] = " "

    def _blank_regex(i: int) -> int:
        end = _js_regex_literal_end(text, i)
        if end is None:
            return i + 1
        for j in range(i + 1, end):
            _blank(j)
        return end

    i = 0
    while i < n:
        ch = text[i]
        # Regex literals: blank the body like a string, atomically.
        if ch == "/" and i in regex_starts:
            i = _blank_regex(i)
            continue
        # Comments.
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in ("\n", "\r"):
                _blank(i)
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            _blank(i)
            _blank(i + 1)
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    _blank(i)
                    _blank(i + 1)
                    i += 2
                    break
                _blank(i)
                i += 1
            continue
        # Single/double-quoted strings.
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    _blank(i)
                    _blank(i + 1)
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                if c in ("\n", "\r"):
                    break
                _blank(i)
                i += 1
            continue
        # Template literals: blank literal segments, keep ${...} code.
        if ch == "`":
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    _blank(i)
                    _blank(i + 1)
                    i += 2
                    continue
                if c == "`":
                    i += 1
                    break
                if c == "$" and i + 1 < n and text[i + 1] == "{":
                    depth = 1
                    i += 2
                    while i < n and depth > 0:
                        cc = text[i]
                        if cc == "/" and i in regex_starts:
                            # Regex inside ${...}: blank like a string.
                            i = _blank_regex(i)
                            continue
                        if cc in ("'", '"', "`"):
                            # Strings INSIDE the interpolation stay
                            # masked (their contents are mentions,
                            # not accesses); only interpolation code
                            # itself remains visible.
                            q2 = cc
                            i += 1
                            while i < n:
                                c2 = text[i]
                                if c2 == "\\" and i + 1 < n:
                                    _blank(i)
                                    _blank(i + 1)
                                    i += 2
                                    continue
                                if c2 == q2:
                                    i += 1
                                    break
                                _blank(i)
                                i += 1
                            continue
                        if cc == "/" and i + 1 < n and text[i + 1] == "/":
                            while i < n and text[i] not in ("\n", "\r"):
                                _blank(i)
                                i += 1
                            continue
                        if cc == "/" and i + 1 < n and text[i + 1] == "*":
                            _blank(i)
                            _blank(i + 1)
                            i += 2
                            while i < n:
                                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                                    _blank(i)
                                    _blank(i + 1)
                                    i += 2
                                    break
                                _blank(i)
                                i += 1
                            continue
                        if cc == "{":
                            depth += 1
                        elif cc == "}":
                            depth -= 1
                        i += 1
                    continue
                _blank(i)
                i += 1
            continue
        i += 1
    return "".join(chars)

def _js_brace_span(expr: str, brace_idx: int) -> tuple[str, int] | None:
    """Inner text and end index (just past `}`) of the brace at `brace_idx` (pure)."""
    depth = 0
    quote: str | None = None
    escaped = False
    i = brace_idx
    while i < len(expr):
        ch = expr[i]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return (expr[brace_idx + 1 : i], i + 1)
        i += 1
    return None

def _js_chain_bases(chain: list[str], doc_aliases: list[str], window_aliases: frozenset[str]) -> tuple[bool, bool]:
    """(is_document_base, is_window_base) for an identifier chain token list."""
    if not chain:
        return (False, False)
    is_doc = chain[0] == "document" or chain[0] in doc_aliases
    is_win = chain[0] in (
        "window", "globalThis", "self", "top", "parent", "opener", "this",
    ) or chain[0] in window_aliases
    if is_win and "document" in chain[1:]:
        is_doc = True
    return (is_doc, is_win)

def _js_destructured_property_names(pattern: str) -> list[str]:
    """Property names destructured by an object pattern's top level (plus nested)."""
    names: list[str] = []
    for raw_part in _js_split_call_args(pattern):
        part = raw_part.strip()
        if not part or part.startswith("..."):
            continue
        rest = ""
        if part[0] in ("'", '"', "`"):
            quote = part[0]
            j = 1
            buf: list[str] = []
            closed = False
            while j < len(part):
                c = part[j]
                if c == "\\" and j + 1 < len(part):
                    decoded, j = _js_decode_escape(part, j)
                    buf.append(decoded)
                    continue
                if c == quote:
                    closed = True
                    break
                buf.append(c)
                j += 1
            if not closed:
                continue
            names.append("".join(buf))
            rest = part[j + 1 :]
        else:
            m = re.match(r"[A-Za-z_$][\w$]*", part)
            if not m:
                continue
            names.append(m.group(0))
            rest = part[m.end() :]
        rest = rest.strip()
        if rest.startswith(":"):
            sub = rest[1:].strip()
            if sub.startswith("{"):
                span = _js_brace_span(sub, 0)
                if span is not None:
                    names.extend(_js_destructured_property_names(span[0]))
    return names

def _js_named_member_violation(prop: str, *, context: str
) -> ReviewDecision | None:
    """Map one extracted member name to its cookie/storage/eval rule, if any."""
    if prop in ("cookie", "cookieStore"):
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=(
                f"browser_eval accesses cookies via {context} "
                f"({prop!r}); cookie access is never allowed via eval"
            ),
            rule_id="js_eval_cookie_access",
            steering_prompt=(
                "Do not read or exfiltrate document.cookie via browser_eval. "
                "Use the zero-JS track (observe(mode='markdown') + ui_find + batch_actions); "
                "if cookie handling is truly required, stop and request_human."
            ),
        )
    if prop in ("localStorage", "sessionStorage"):
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=(
                f"browser_eval accesses web storage via {context} "
                f"({prop!r}); localStorage/sessionStorage access is blocked"
            ),
            rule_id="js_eval_storage_access",
            steering_prompt=(
                "Do not read or write localStorage/sessionStorage via browser_eval. "
                "Use the zero-JS track (observe(mode='markdown') + ui_find + batch_actions)."
            ),
        )
    if prop in ("eval", "Function"):
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=(
                f"browser_eval uses nested eval/Function via {context} "
                f"({prop!r}); nested eval is blocked because browser_eval "
                "itself already executes JS and a second-stage eval has "
                "no legitimate need here"
            ),
            rule_id="js_eval_nested_eval",
            steering_prompt=(
                "Do not wrap JS in eval()/new Function() inside browser_eval: the snippet "
                "already runs as JS. Use the zero-JS track "
                "(observe(mode='markdown') + ui_find + batch_actions) or plain expressions."
            ),
        )
    return None

def _js_destructuring_violation(expr: str, doc_aliases: list[str], window_aliases: frozenset[str]
) -> ReviewDecision | None:
    """Block `const {cookie} = document`-style destructuring (R16, original text)."""
    i = 0
    while i < len(expr):
        start = expr.find("{", i)
        if start == -1:
            break
        span = _js_brace_span(expr, start)
        if span is None:
            break
        inner, end = span
        j = end
        while j < len(expr) and expr[j].isspace():
            j += 1
        if j >= len(expr) or expr[j] != "=" or expr[j + 1 : j + 2] in ("=", ">"):
            i = end
            continue
        j += 1
        while j < len(expr) and expr[j].isspace():
            j += 1
        rhs = re.match(
            r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*", expr[j:]
        )
        if not rhs:
            i = end
            continue
        chain = re.findall(r"[A-Za-z_$][\w$]*", rhs.group(0))
        is_doc, is_win = _js_chain_bases(chain, doc_aliases, window_aliases)
        if is_doc or is_win:
            for prop in _js_destructured_property_names(inner):
                verdict = _js_named_member_violation(
                    prop, context="destructuring assignment"
                )
                if verdict is not None:
                    return verdict
        i = end
    return None

def _js_reflect_get_violation(expr: str, doc_aliases: list[str], window_aliases: frozenset[str]
) -> ReviewDecision | None:
    """Block `Reflect.get(document, 'cookie')`-style accesses (R16, original text)."""
    for m in re.finditer(
        r"\bReflect\s*(?:\.\s*get|\[\s*['\"`]get['\"`]\s*\])\s*\(", expr
    ):
        args = _js_split_call_args(expr[m.end() :])
        if len(args) < 2:
            continue
        first = args[0].strip()
        if not re.fullmatch(
            r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*", first
        ):
            continue
        chain = re.findall(r"[A-Za-z_$][\w$]*", first)
        is_doc, is_win = _js_chain_bases(chain, doc_aliases, window_aliases)
        if not (is_doc or is_win):
            continue
        value = _js_exact_string_literal_value(args[1].strip())
        if value is None:
            continue
        verdict = _js_named_member_violation(
            value, context="Reflect.get"
        )
        if verdict is not None:
            return verdict
    return None

def _js_navigator_bracket_violation(expr: str) -> ReviewDecision | None:
    """Judge `navigator['sendBeacon'|'fetch'|'open'](url, ...)` by member (R19).

    Dot-form `navigator.sendBeacon(...)` is already caught by the
    network-call regex; the bracket form hid the member name inside
    quotes. Only a single decoded string-literal key naming a known
    network member is judged (first argument, fetch target rules);
    other navigator bracket accesses are left to the other rules.
    Runs on the comment-masked structural copy, after window-bracket
    lowering (so `window['navigator']['sendBeacon']` resolves too).
    """
    for m in re.finditer(r"\bnavigator\s*\[", expr):
        span = _js_bracket_span(expr, m.end() - 1)
        if span is None:
            continue
        inner, end = span
        value = _js_exact_string_literal_value(inner)
        if value not in ("sendBeacon", "fetch", "open"):
            continue
        j = end
        while j < len(expr) and expr[j].isspace():
            j += 1
        if j >= len(expr) or expr[j] != "(":
            continue
        args = _js_split_call_args(expr[j + 1 :])
        verdict = _judge_js_target_expression(
            args[0] if args else "", f"navigator['{value}']("
        )
        if verdict is not None:
            return verdict
    return None

def _js_get_own_property_descriptor_violation(expr: str
) -> ReviewDecision | None:
    """Block descriptor-key reads of cookie/storage/eval members (R19).

    `Object.getOwnPropertyDescriptor(x, 'cookie')` (and the Reflect
    peer, dot or bracket receiver form) yields the property
    descriptor whose getter reaches the guarded value, whatever
    object `x` is -- the judged position is the decoded literal
    property name, mapped like Reflect.get names.
    """
    for m in re.finditer(
        r"\b(?:Object|Reflect)\s*(?:\.\s*getOwnPropertyDescriptor"
        r"|\[\s*['\"`]getOwnPropertyDescriptor['\"`]\s*\])\s*\(",
        expr,
    ):
        args = _js_split_call_args(expr[m.end() :])
        if len(args) < 2:
            continue
        value = _js_exact_string_literal_value(args[1].strip())
        if value is None:
            continue
        verdict = _js_named_member_violation(
            value, context="getOwnPropertyDescriptor"
        )
        if verdict is not None:
            return verdict
    return None

def _js_set_attribute_violation(expr: str) -> ReviewDecision | None:
    """Judge `el.setAttribute('src'|'href'|'icon', url)` like `Image.src` (R19).

    The receiver element type cannot be proven statically, so a
    network-carrier attribute name (decoded literal) with an
    absolute/private/dynamic value blocks as a whole, while a
    plain relative literal passes -- the same target rules as
    `new Image().src = ...`. Non-carrier attributes pass here.
    """
    for m in re.finditer(r"\.\s*setAttribute\s*\(", expr):
        args = _js_split_call_args(expr[m.end() :])
        if len(args) < 2:
            continue
        attr = _js_exact_string_literal_value(args[0].strip())
        if attr is None or attr.lower() not in _JS_SET_ATTRIBUTE_NETWORK_ATTRS:
            continue
        verdict = _judge_js_target_expression(
            args[1], f"setAttribute('{attr.lower()}',"
        )
        if verdict is not None:
            return verdict
    return None

def review_js_expression(expression: Any) -> ReviewDecision:
    """Statically review a `browser_eval` expression; `block` never reaches CDP.

    See the boundary comment above: cookie/storage access and
    private/loopback literals are always blocked; network calls are only
    approved for plain relative-path literal targets.
    """
    # Run every rule below on an optional-chaining-normalized copy so
    # `document?.cookie`, `fetch?.('https://evil.com')`, `window?.open(...)`
    # and bracket optional access cannot slip past the plain-access rules.
    expr = _js_normalize_optional_chaining(str(expression or ""))
    if not expr.strip():
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason="browser_eval expression is empty",
            rule_id="js_eval_empty",
            steering_prompt=(
                "Provide a non-empty JS expression, or use the zero-JS track: "
                "observe(mode='markdown') + ui_find + batch_actions."
            ),
        )
    # Three-copy caliber (R19): from here `expr` is the comment-masked
    # structural copy (comments blanked, string literals intact), so
    # `fetch/*x*/(...)` / `eval/*x*/(...)` collapse to whitespace and
    # every structural rule below sees the call shape. String-target
    # classification still reads the intact literals in this copy;
    # the keyword masked copy below blanks strings too and feeds
    # only the pure keyword rules.
    expr = _js_mask_comments(expr)
    # Lightweight alias dataflow for the whole expression (see the
    # boundary comment): `const d = document`, `const f = fetch`, ...
    aliases = _js_alias_map(expr)
    doc_aliases = [n for n, k in aliases.items() if k == "document"]
    window_aliases = frozenset(n for n, k in aliases.items() if k == "window")
    fetch_aliases = [n for n, k in aliases.items() if k == "fetch"]
    storage_aliases = frozenset(n for n, k in aliases.items() if k == "storage")
    # Window/global bracket access (`window[...]`, `globalThis[...]`,
    # window aliases, chains rooted at them): a dynamic key (string
    # concatenation like 'doc'+'ument', a variable, any expression)
    # hides which member is reached, so it is blocked outright; a
    # single-literal key is lowered to the bare member so the rules
    # below classify it by what it points at (`window['fetch'](url)`
    # as fetch, `window['document'].cookie` as document.cookie, ...).
    # Legitimate browser_eval snippets almost never need computed
    # window keys -- `window.fetch`/`fetch` say the same statically.
    _win_bases = frozenset(
        {"window", "globalThis", "self", "top", "parent", "opener", "this"}
        | set(window_aliases)
    )
    # Dynamic-key blocking applies only to window-class receivers
    # (R19): `this` stays literal-only above, so an ordinary object's
    # `this[key]` computed access passes, while `this['fetch']`
    # still lowers and is classified by the member it points at.
    _win_dynamic_bases = frozenset(
        {"window", "globalThis", "self", "top", "parent", "opener"}
        | set(window_aliases)
    )
    normalized_expr, dynamic_window_hit = _js_normalize_window_bracket_access(
        expr, _win_bases, dynamic_bases=_win_dynamic_bases
    )
    if dynamic_window_hit is not None:
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=(
                f"browser_eval uses dynamic window-member access "
                f"({dynamic_window_hit[:60]!r}); the pointed-to member cannot be "
                "proven statically, so computed window keys are blocked"
            ),
            rule_id="js_eval_dynamic_window_access",
            steering_prompt=(
                "Use dot access or the bare global inside browser_eval instead of "
                "computed window keys (e.g. window.fetch(...) or fetch(...)): a "
                "concatenated/variable window key hides the member (document, "
                "fetch, eval, ...) from static review. Legitimate eval rarely "
                "needs computed window keys."
            ),
        )
    if normalized_expr != expr:
        expr = normalized_expr
        aliases = _js_alias_map(expr)
        doc_aliases = [n for n, k in aliases.items() if k == "document"]
        window_aliases = frozenset(n for n, k in aliases.items() if k == "window")
        fetch_aliases = [n for n, k in aliases.items() if k == "fetch"]
        storage_aliases = frozenset(n for n, k in aliases.items() if k == "storage")
    # Masked copy for the pure keyword rules only (see the boundary
    # comment): string contents/comments blanked, interpolations and
    # all code kept. Structural rules below keep using the
    # comment-masked `expr` (strings intact).
    masked_expr = _js_mask_strings_and_comments(expr)
    # Nested eval is always blocked: this tool itself already executes
    # JS, so eval()/new Function() as a second stage has no legitimate
    # need in a browser_eval snippet. Name detection runs on the
    # string-masked copy (R20: a string merely mentioning `eval(` is
    # not a call; the mask preserves length, so positions still line
    # up with `expr` for any argument reads).
    nested_eval_hit = (
        _JS_NESTED_EVAL_RE.search(masked_expr)
        or _JS_NEW_FUNCTION_RE.search(masked_expr)
        or _JS_BARE_FUNCTION_RE.search(masked_expr)
    )
    if nested_eval_hit is None:
        for alias_name, kind in aliases.items():
            if kind == "eval" and re.search(rf"\b{re.escape(alias_name)}\s*\(", masked_expr):
                nested_eval_hit = re.search(rf"\b{re.escape(alias_name)}\s*\(", masked_expr)
                break
    if nested_eval_hit is not None:
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=(
                f"browser_eval uses nested eval/Function ({nested_eval_hit.group(0)[:60]!r}); "
                "nested eval is blocked because browser_eval itself already executes JS "
                "and a second-stage eval has no legitimate need here"
            ),
            rule_id="js_eval_nested_eval",
            steering_prompt=(
                "Do not wrap JS in eval()/new Function() inside browser_eval: the snippet "
                "already runs as JS. Use the zero-JS track "
                "(observe(mode='markdown') + ui_find + batch_actions) or plain expressions."
            ),
        )
    # Destructuring / Reflect.get / getOwnPropertyDescriptor forms
    # of the same accesses, and `navigator['sendBeacon'](...)` member
    # classification, judged on the comment-masked structural copy
    # (their string/RHS positions are structural).
    named_violation = (
        _js_destructuring_violation(expr, doc_aliases, window_aliases)
        or _js_reflect_get_violation(expr, doc_aliases, window_aliases)
        or _js_get_own_property_descriptor_violation(expr)
        or _js_navigator_bracket_violation(expr)
    )
    if named_violation is not None:
        return named_violation
    # `setTimeout('code')` / `setInterval("code")`: a string-literal
    # first argument executes code-as-string, i.e. nested eval.
    # Function-reference first arguments are judged by the other
    # rules (their bodies still ride the original text). Timer
    # aliases (`const t = window.setTimeout; t('code')`) take the
    # same judgement.
    # Timer name/alias detection also runs on the masked copy (R20,
    # same principle as nested-eval names); arguments still read
    # from `expr` at the masked match's index.
    _timer_names = {"setTimeout", "setInterval"}
    for _tm in re.finditer(
        r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*"
        r"(?:(?:window|globalThis|self|top|parent|opener)\s*\.\s*)?(setTimeout|setInterval)\b",
        masked_expr,
    ):
        if _tm.group(1) not in _JS_RESERVED_ALIAS_NAMES:
            _timer_names.add(_tm.group(1))
    for _ in range(8):
        _changed = False
        for _m in _JS_ALIAS_REF_ASSIGN_RE.finditer(masked_expr):
            if (
                _m.group(2) in _timer_names
                and _m.group(1) not in _timer_names
                and _m.group(1) not in _JS_RESERVED_ALIAS_NAMES
            ):
                _timer_names.add(_m.group(1))
                _changed = True
        if not _changed:
            break
    _timer_alt = "|".join(sorted((re.escape(t) for t in _timer_names), key=len, reverse=True))
    for timer_call in re.finditer(rf"\b({_timer_alt})\s*\(", masked_expr):
        timer_args = _js_split_call_args(expr[timer_call.end() :])
        if timer_args and timer_args[0].strip()[:1] in ("'", '"', "`"):
            return ReviewDecision(
                verdict="block",
                risk_level="high",
                reason=(
                    f"browser_eval uses {timer_call.group(1)} with a code string "
                    f"({timer_call.group(0)[:60]!r}); nested eval is blocked because "
                    "browser_eval itself already executes JS and a second-stage "
                    "eval has no legitimate need here"
                ),
                rule_id="js_eval_nested_eval",
                steering_prompt=(
                    "Do not pass a code string to setTimeout/setInterval inside "
                    "browser_eval: the snippet already runs as JS. Pass a function "
                    "reference, or use the zero-JS track."
                ),
            )
    # Cookie keyword rules run on the MASKED copy (string/comment
    # mentions no longer trip them); the bracket form is structural
    # -- its string content is the judged key -- and runs on the
    # ORIGINAL text first.
    cookie_bracket_hit = _JS_COOKIE_BRACKET_RE.search(expr)
    if cookie_bracket_hit:
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=f"browser_eval accesses cookies ({cookie_bracket_hit.group(0)[:60]!r}); cookie access is never allowed via eval",
            rule_id="js_eval_cookie_access",
            steering_prompt=(
                "Do not read or exfiltrate document.cookie via browser_eval. "
                "Use the zero-JS track (observe(mode='markdown') + ui_find + batch_actions); "
                "if cookie handling is truly required, stop and request_human."
            ),
        )
    for rule_id, pat in (
        ("js_eval_cookie_access", _JS_COOKIE_DOT_RE),
        ("js_eval_cookie_access", _JS_COOKIE_STORE_RE),
    ):
        m = pat.search(masked_expr)
        if m:
            return ReviewDecision(
                verdict="block",
                risk_level="high",
                reason=f"browser_eval accesses cookies ({m.group(0)[:60]!r}); cookie access is never allowed via eval",
                rule_id=rule_id,
                steering_prompt=(
                    "Do not read or exfiltrate document.cookie via browser_eval. "
                    "Use the zero-JS track (observe(mode='markdown') + ui_find + batch_actions); "
                    "if cookie handling is truly required, stop and request_human."
                ),
            )
    # Document aliases inherit the cookie rule (`const d = document;
    # d.cookie` is document.cookie for screening purposes).
    for alias_name in doc_aliases:
        alias_cookie = re.search(rf"\b{re.escape(alias_name)}\s*\.\s*cookie\b", masked_expr, re.IGNORECASE)
        if alias_cookie:
            return ReviewDecision(
                verdict="block",
                risk_level="high",
                reason=(
                    f"browser_eval accesses cookies via document alias {alias_name!r} "
                    f"({alias_cookie.group(0)[:60]!r}); cookie access is never allowed via eval"
                ),
                rule_id="js_eval_cookie_access",
                steering_prompt=(
                    "Do not read or exfiltrate cookies via browser_eval, including through "
                    "aliases of `document`. Use the zero-JS track "
                    "(observe(mode='markdown') + ui_find + batch_actions); if cookie "
                    "handling is truly required, stop and request_human."
                ),
            )
    # Any `document[...]` computed access (or its aliases) is blocked:
    # legitimate snippets use dot access (`document.title`); bracket
    # access exists here almost only to hide `cookie`/method lookups.
    for bracket_base in ("document", *doc_aliases):
        bracket_hit = re.search(rf"\b{re.escape(bracket_base)}\s*\[", expr)
        if bracket_hit:
            return ReviewDecision(
                verdict="block",
                risk_level="high",
                reason=(
                    f"browser_eval uses bracket access on {bracket_base!r} "
                    f"({bracket_hit.group(0)[:60]!r}); document[...] computed access is blocked"
                ),
                rule_id="js_eval_document_bracket_access",
                steering_prompt=(
                    "Use dot access (e.g. document.title) inside browser_eval instead of "
                    "document[...]: computed document keys are blocked because they hide "
                    "cookie/method lookups from static review."
                ),
            )
    # Storage is a pure keyword token: masked copy only, so string
    # mentions (`includes('localStorage')`, comparisons against the
    # literal) and comments pass, real accesses still block.
    storage_hit = _JS_STORAGE_RE.search(masked_expr)
    if storage_hit:
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=f"browser_eval accesses web storage ({storage_hit.group(0)!r}); localStorage/sessionStorage access is blocked",
            rule_id="js_eval_storage_access",
            steering_prompt=(
                "Do not read or write localStorage/sessionStorage via browser_eval. "
                "Use the zero-JS track (observe(mode='markdown') + ui_find + batch_actions)."
            ),
        )
    private_hit = _js_private_literal_hit(expr)
    if private_hit is not None:
        return ReviewDecision(
            verdict="block",
            risk_level="critical",
            reason=f"browser_eval contains a private/loopback/link-local literal {private_hit!r}",
            rule_id="js_eval_private_target",
            steering_prompt=(
                "Private, loopback and link-local targets (10.x, 192.168.x, 172.16-31.x, "
                "127.x, 169.254.x, localhost) are blocked by design. Use a same-origin "
                "relative path or a public URL through the normal navigation tools."
            ),
        )
    # Network-call NAME detection runs on the string-masked copy
    # (R20: a string merely mentioning `fetch(` / `sendBeacon(` is
    # not a call); argument/target reads below still use `expr` at
    # the masked match's (length-aligned) index, so string-literal
    # target classification is unchanged.
    for call in _JS_NETWORK_CALL_RE.finditer(masked_expr):
        kind = (
            call.group(1) or call.group(2) or call.group(3) or "open"
        ).strip().lower()
        if kind == "xmlhttprequest":
            continue  # constructor takes no URL; the `.open(...)` call is judged below
        if kind == "open":
            # `XMLHttpRequest.open(method, url)`: the URL is the second
            # argument, never the method literal in the first. The receiver
            # cannot be proven an XHR statically, so an unproven-receiver
            # `.open(` is judged conservatively by its second argument
            # (see _review_js_open_call); window-class receivers are
            # judged by their first argument instead. A bare `open(url)`
            # has no receiver and is exactly `window.open(url)`, so its
            # URL is the first argument. Dynamic `import(url)` and
            # `new EventSource(url)` fall through to the generic
            # first-argument classification below, like `fetch`.
            open_verdict = _review_js_open_call(
                expr,
                call,
                bare_global_open=(call.group(3) or "").lower() == "open",
                window_aliases=window_aliases,
                storage_aliases=storage_aliases,
            )
            if open_verdict is not None:
                return open_verdict
            continue
        rule_label = f"{kind}("

        def _dynamic(reason: str) -> ReviewDecision:
            return ReviewDecision(
                verdict="block",
                risk_level="high",
                reason=reason,
                rule_id="js_eval_dynamic_network_target",
                steering_prompt=(
                    "Pass network targets as exactly one plain relative-path "
                    "string literal argument (e.g. fetch('/api/...')), or use "
                    "the zero-JS track. Dynamic, concatenated, transformed "
                    "(replace/concat/member/call/ternary) or variable targets "
                    "are blocked."
                ),
            )

        # Same exact-one-literal rule as `_review_js_open_call`: split the
        # call arguments (nested/string aware) and require the *first*
        # argument to be exactly one quoted literal with nothing after it.
        # Any suffix expression (`.replace(...)`, `.concat(...)`, `+ x`,
        # function call, member access, ternary, indexing, template) makes
        # the raw first argument longer than the literal -> dynamic.
        call_args = _js_split_call_args(expr[call.end() :])
        if not call_args:
            return _dynamic(
                f"browser_eval network call {rule_label} has no target argument; "
                "same-origin cannot be proven statically"
            )
        raw_target = call_args[0].strip()
        # The whole target argument expression is a network-target
        # context: an integer-encoded private IPv4 anywhere in it (bare
        # or quoted, e.g. `'http://' + 3232235521`) gets the private rule
        # rather than the generic dynamic-target rule below.
        int_hit = _js_integer_ip_hit(raw_target)
        if int_hit is not None:
            return ReviewDecision(
                verdict="block",
                risk_level="critical",
                reason=f"browser_eval network call {rule_label} targets private/loopback integer-encoded host {int_hit!r}",
                rule_id="js_eval_private_target",
            )
        if not raw_target.startswith(("'", '"')):
            return _dynamic(
                f"browser_eval network call {rule_label} has a non-literal/dynamic target; "
                "same-origin cannot be proven statically"
            )
        parsed = _js_string_literal_at(raw_target)
        if parsed is None:
            return _dynamic(
                f"browser_eval network call {rule_label} target literal is unterminated"
            )
        target, _end = parsed
        if raw_target[_end:].strip():
            return _dynamic(
                f"browser_eval network call {rule_label} target is not exactly one "
                f"relative-path literal ({raw_target[_end:].strip()[:40]!r} after the literal); "
                "transformed/concatenated targets are blocked"
            )
        verdict = _classify_js_network_target(target, rule_label)
        if verdict is not None:
            return verdict
    # Fetch aliases (`const f = fetch; f(url)`) take the same
    # first-argument target classification as a literal `fetch(...)`.
    # Name detection on the masked copy (R20), arguments from `expr`.
    for alias_name in fetch_aliases:
        for alias_call in re.finditer(rf"\b{re.escape(alias_name)}\s*\(", masked_expr):
            alias_args = _js_split_call_args(expr[alias_call.end() :])
            if not alias_args:
                return ReviewDecision(
                    verdict="block",
                    risk_level="high",
                    reason=(
                        f"browser_eval network call {alias_name}( has no target argument; "
                        "same-origin cannot be proven statically"
                    ),
                    rule_id="js_eval_dynamic_network_target",
                )
            verdict = _judge_js_target_expression(alias_args[0], f"{alias_name}(")
            if verdict is not None:
                return verdict
    # `new Image(...).src = <rhs>` and
    # `document.createElement('img'|'script').src = <rhs>` network
    # loads (direct forms first, then variables assigned from either
    # constructor, plus alias-of-image-variable hops). The RHS takes
    # the fetch target rules: relative or `data:` literals pass,
    # absolute/host-like/private/dynamic values block. The script
    # tag (R16) is the same framework expanded to the literal:
    # a <script src> assignment is a code load, so direct and
    # variable forms classify exactly like img.
    image_src_checks: list[tuple[str, re.Match[str]]] = []
    for m in re.finditer(r"\bnew\s+Image\s*\([^)]*\)\s*\.\s*src\s*=(?![=>])", expr):
        image_src_checks.append(("new Image().src =", m))
    _create_bases = ("document", *doc_aliases)
    _create_alt = "|".join(re.escape(b) for b in _create_bases)
    for m in re.finditer(
        rf"\b(?:{_create_alt})\s*\.\s*createElement\s*\(\s*(['\"`])(img|script)\1\s*\)\s*\.\s*src\s*=(?![=>])",
        expr,
        re.IGNORECASE,
    ):
        image_src_checks.append((f"createElement('{m.group(2).lower()}').src =", m))
    image_vars = {
        m.group(1) for m in _JS_IMAGE_ASSIGN_RE.finditer(expr)
    } | {
        m.group(1)
        for m in re.finditer(
            rf"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(?:{_create_alt})\s*\.\s*createElement\s*\(\s*(['\"`])(img|script)\2\s*\)",
            expr,
            re.IGNORECASE,
        )
    }
    # Alias-of-image-variable hops (`const j = im`) take the same
    # judgement, propagated to a fixpoint like the base aliases.
    for _ in range(16):
        _changed = False
        for _m in _JS_ALIAS_REF_ASSIGN_RE.finditer(expr):
            _lhs, _rhs = _m.group(1), _m.group(2)
            if (
                _rhs in image_vars
                and _lhs not in image_vars
                and _lhs not in _JS_RESERVED_ALIAS_NAMES
            ):
                image_vars.add(_lhs)
                _changed = True
        if not _changed:
            break
    for var_name in sorted(image_vars):
        for m in re.finditer(rf"\b{re.escape(var_name)}\s*\.\s*src\s*=(?![=>])", expr):
            image_src_checks.append((f"{var_name}.src =", m))
    for rule_label, m in image_src_checks:
        verdict = _judge_js_target_expression(
            _js_assignment_rhs(expr, m.end()), rule_label
        )
        if verdict is not None:
            return verdict
    # `el.setAttribute('src'|'href'|'icon', url)` network-carrier
    # loads take the same Image.src target rules (R19).
    set_attribute_verdict = _js_set_attribute_violation(expr)
    if set_attribute_verdict is not None:
        return set_attribute_verdict
    # Navigation sinks: `location.href = <rhs>`, bare `location = <rhs>`
    # (incl. `window.location =`), `location.assign/replace(<url>)`.
    # Same fetch target rules as above, plus the R20 scheme check:
    # a decoded `javascript:` / `data:text/html` value blocks here
    # even though `_classify_js_network_target` lets scheme values
    # fall through. Reads (`location.href` in a
    # comparison/return) carry no `=` assignment and are unaffected.
    for m in re.finditer(r"\blocation\s*\.\s*href\s*=(?![=>])", expr):
        _rhs = _js_assignment_rhs(expr, m.end())
        verdict = _js_location_scheme_violation(_rhs, "location.href =")
        if verdict is not None:
            return verdict
        verdict = _judge_js_target_expression(_rhs, "location.href =")
        if verdict is not None:
            return verdict
    for m in re.finditer(r"\blocation\s*\.\s*(assign|replace)\s*\(", expr):
        loc_args = _js_split_call_args(expr[m.end() :])
        if not loc_args:
            return ReviewDecision(
                verdict="block",
                risk_level="high",
                reason=(
                    f"browser_eval network call location.{m.group(1)}("
                    " has no target argument; same-origin cannot be proven statically"
                ),
                rule_id="js_eval_dynamic_network_target",
            )
        verdict = _js_location_scheme_violation(
            loc_args[0], f"location.{m.group(1)}("
        )
        if verdict is not None:
            return verdict
        verdict = _judge_js_target_expression(
            loc_args[0], f"location.{m.group(1)}("
        )
        if verdict is not None:
            return verdict
    for m in re.finditer(r"(?<![\w$])location\s*=(?![=>])", expr):
        _rhs = _js_assignment_rhs(expr, m.end())
        verdict = _js_location_scheme_violation(_rhs, "location =")
        if verdict is not None:
            return verdict
        verdict = _judge_js_target_expression(_rhs, "location =")
        if verdict is not None:
            return verdict
    return ReviewDecision(
        verdict="approve", risk_level="low", reason="js_eval_static_review_ok", rule_id="js_eval_ok"
    )

def _review_js_open_call(expr: str,
    call: re.Match[str],
    *,
    bare_global_open: bool = False,
    window_aliases: frozenset[str] = frozenset(),
    storage_aliases: frozenset[str] = frozenset(),
) -> ReviewDecision | None:
    """Judge one `.open(...)` call; `None` means an allowed relative URL target.

    `XMLHttpRequest.open(method, url)` targets the *second* argument and a
    one-argument call has no URL to prove same-origin, so it is blocked as
    dynamic. The receiver variable cannot be proven to be an XHR, hence the
    conservative rule for unproven receivers: any `.open(` whose URL
    argument is absolute, host-like, private, or non-literal
    (variable/template/concatenated) is blocked, while a plain
    relative-path literal second argument passes. Window-class receivers
    (`window`/`globalThis`/`self`/`top`/`parent`/`opener`/`this`, incl.
    chains rooted at one of them, on the `?.`-normalized copy too) are
    the exception: their URL is the *first* argument and takes priority
    over the XHR-style second-argument reading. Storage/DB receivers
    (`caches`/`indexedDB`/`localStorage`/`sessionStorage` or their
    aliases, R19/R20) are whitelisted before that classification:
    `caches.open(name)` is CacheStorage and `indexedDB.open(name)` is
    an IndexedDB database open, not XHR/window open (other
    `caches.*`/`indexedDB.*` network behaviour is outside this JS
    review surface). A zero-argument unproven-receiver `.open()`
    also passes (R20): XHR needs at least two arguments, so it
    cannot be XHR (e.g. `dialog.open()`); window/bare receivers keep
    their missing-URL block.
    """

    def _dynamic(reason: str) -> ReviewDecision:
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=reason,
            rule_id="js_eval_dynamic_network_target",
            steering_prompt=(
                "Pass XMLHttpRequest.open targets as XMLHttpRequest.open(method, "
                "'/relative/path') with a plain string literal URL, or use the "
                "zero-JS track. Dynamic, concatenated, variable or missing URL "
                "arguments are blocked."
            ),
        )

    args = _js_split_call_args(expr[call.end() :])
    # Only a genuine window-class receiver takes its URL first:
    # `window.open`, `globalThis.open`, `self.open`, `top.open`,
    # `parent.open`, `opener.open`, `this.open`, and chains rooted at
    # one of them ending in a window-class token (`globalThis.window.open`,
    # `this.window.open`, `window.top.open` — the expression here is
    # already the `?.`-normalized copy, so `window?.open` counts too).
    # Any other receiver chain (`x.open`, `foo.window.open`,
    # `new XMLHttpRequest().open`) keeps the XHR-style second argument.
    _window_tokens = ("window", "globalThis", "self", "top", "parent", "opener", "this")
    chain_match = re.search(
        r"([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*$", expr[: call.start()]
    )
    chain = re.findall(r"[A-Za-z_$][\w$]*", chain_match.group(1)) if chain_match else []
    # Window aliases (`const w = window; w.open(url)`) count as window
    # receivers too: their URL is the first argument, never XHR-style.
    _window_like = set(_window_tokens) | set(window_aliases)
    is_window_receiver = bool(
        chain
        and chain[-1] in _window_like
        and (len(chain) == 1 or chain[0] in _window_like)
    )
    # Storage/DB-object whitelist (R19/R20), checked before
    # URL-argument classification: the immediate receiver of `.open(`
    # is a storage object (`caches.open('v1')`, `indexedDB.open('db')`,
    # `window.caches.open(...)`) or a tracked alias of one
    # (`const c = caches; c.open(name)`).
    _storage_receivers = {"caches", "indexedDB", "localStorage", "sessionStorage"} | set(
        storage_aliases
    )
    if chain and chain[-1] in _storage_receivers:
        return None
    # Zero-argument unproven-receiver `.open()` (R20): cannot be XHR
    # (which needs method+url), so it is not a network call here
    # (`dialog.open()`). `_js_split_call_args` yields `['']` for
    # `()`/`( )`, hence the single-empty-argument test. Window/bare
    # receivers keep the missing-URL judgement below.
    _is_zero_arg = not args or (len(args) == 1 and not args[0].strip())
    if _is_zero_arg and not bare_global_open and not is_window_receiver:
        return None
    # Bare `open(url)` is global `window.open(url)`: URL is first argument.
    url_index = 0 if (bare_global_open or is_window_receiver) else 1
    if len(args) <= url_index:
        if bare_global_open or is_window_receiver:
            return _dynamic(
                "browser_eval network call open( has no URL argument; "
                "global/window open(url) requires a first-argument URL that cannot "
                "be proven same-origin here"
            )
        return _dynamic(
            "browser_eval network call .open( has "
            f"only {len(args)} argument(s); XMLHttpRequest.open(method, url) "
            "requires a second-argument URL that cannot be proven same-origin here"
        )
    raw_target = args[url_index].strip()
    # Integer-encoded private IPv4 anywhere in the URL argument
    # expression (bare or quoted) is a private target, as for fetch.
    int_hit = _js_integer_ip_hit(raw_target)
    if int_hit is not None:
        return ReviewDecision(
            verdict="block",
            risk_level="critical",
            reason=f"browser_eval network call .open( targets private/loopback integer-encoded host {int_hit!r}",
            rule_id="js_eval_private_target",
        )
    if not raw_target.startswith(("'", '"')):
        return _dynamic(
            "browser_eval network call .open( has a non-literal/dynamic URL "
            "argument; same-origin cannot be proven statically"
        )
    parsed = _js_string_literal_at(raw_target)
    if parsed is None:
        return _dynamic("browser_eval network call .open( URL literal is unterminated")
    target, end = parsed
    if raw_target[end:].strip():
        return _dynamic(
            "browser_eval network call .open( URL is concatenated/dynamic "
            f"({raw_target[end:].strip()[:40]!r} after the literal)"
        )
    return _classify_js_network_target(target, ".open(")

def _classify_js_network_target(target: str, rule_label: str) -> ReviewDecision | None:
    """Judge one literal network target; `None` means an allowed relative path (pure)."""
    # R20 backslash normalisation: `target` is the JS-decoded string
    # value, so an escaped `\\` in the source is one literal `\` here.
    # URL parsing for http(s) (special schemes) treats `\` as `/`, so
    # `/\evil.com` really resolves to `//evil.com` cross-origin while
    # `/api\v1` resolves to the same-origin `/api/v1`. All checks
    # below (absolute, relative-prefix, host-like, bare segment) run
    # on the normalised value.
    t = str(target or "").strip().replace("\\", "/")
    if not t:
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=f"browser_eval network call {rule_label} has an empty target",
            rule_id="js_eval_dynamic_network_target",
        )
    # Integer-encoded IPv4 in a network-target literal (e.g.
    # `http://3232235521/...` or `http://0xc0a80001/...`): this is the
    # network-target context where bare-integer decoding applies, unlike
    # pure arithmetic elsewhere in the expression.
    int_hit = _js_integer_ip_hit(t)
    if int_hit is not None:
        return ReviewDecision(
            verdict="block",
            risk_level="critical",
            reason=f"browser_eval network call {rule_label} targets private/loopback integer-encoded host {int_hit!r}",
            rule_id="js_eval_private_target",
        )
    # Absolute URLs (scheme://host or //host): private hosts get the private
    # rule; any other absolute host cannot be proven same-origin statically.
    host: str | None = None
    if "://" in t:
        host = urlparse(t).hostname
    elif t.startswith("//"):
        host = urlparse("https:" + t).hostname
    if host:
        low_host = str(host).strip().lower().rstrip(".")
        if (
            low_host in _JS_PRIVATE_HOSTNAMES
            or low_host.endswith(".localhost")
            or _is_private_ip_literal(low_host)
        ):
            return ReviewDecision(
                verdict="block",
                risk_level="critical",
                reason=f"browser_eval network call {rule_label} targets private/loopback host {host!r}",
                rule_id="js_eval_private_target",
            )
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=(
                f"browser_eval network call {rule_label} targets absolute URL {t[:80]!r}; "
                "non-same-origin targets cannot be proven statically"
            ),
            rule_id="js_eval_non_same_origin_network",
            steering_prompt=(
                "Use a same-origin relative path (e.g. fetch('/api/...')) inside "
                "browser_eval, or navigate/observe through the normal tools for "
                "cross-origin work."
            ),
        )
    if t.startswith(("/", "./", "../", "?", "#")):
        return None  # plain relative path: same-origin by construction
    # Bare single filename segment (R20): no slash before any
    # query/fragment. A dotless segment (`api`, `data`) is a plain
    # relative segment, and a dotted segment whose final label is a
    # known file extension (`data.json`) is a filename in the page
    # directory, not a host -- both pass. A dotted segment whose
    # final label is not a file extension (`example.com`) keeps the
    # host-like block below.
    _bare_main = re.split(r"[?#]", t, maxsplit=1)[0]
    if "/" not in _bare_main:
        if "." not in _bare_main:
            return None  # bare relative segment like `api`
        _ext_match = re.fullmatch(r".+\.([A-Za-z0-9]+)", _bare_main)
        if _ext_match and _ext_match.group(1).lower() in _JS_BARE_FILENAME_EXTENSIONS:
            return None  # plain filename segment like `data.json`
    if re.match(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:[/:?#]|$)", t):
        return ReviewDecision(
            verdict="block",
            risk_level="high",
            reason=f"browser_eval network call {rule_label} targets host-like {t[:80]!r}; not a relative path",
            rule_id="js_eval_non_same_origin_network",
        )
    return None  # bare relative path segment like `api/items`

# Backwards/eval-named alias used by host dispatch docs.
def review_browser_eval(expression: Any) -> ReviewDecision:
    return review_js_expression(expression)


# Late imports (see module docstring): ReviewDecision / IPV4_TOKEN_RE are
# authoritative in reviewer.py; importing them here, after every definition
# above, keeps both `import reviewer_js` and `import reviewer` working.
from .reviewer import IPV4_TOKEN_RE, ReviewDecision  # noqa: E402
