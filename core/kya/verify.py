"""Web Bot Auth verification (spec know-your-agent, 3.3).

HTTP Message Signatures (RFC 9421), Ed25519 only, `tag="web-bot-auth"`, a
`Signature-Agent` naming the operator, `keyid` = the key's RFC 7638
thumbprint. Both Signature-Agent forms are accepted:

    string form      Signature-Agent: "https://chatgpt.com"
    dictionary form  Signature-Agent: sig1="https://chatgpt.com"
                     (covered as "signature-agent";key="sig1")

Covered components supported: "@authority", "@method", "@path", "@query",
"@scheme", "@target-uri", "signature-agent" and plain header fields.

`check()` answers one stamp:
    {"agent": "<operator origin or the raw claim>", "verified": bool, "reason": ...}
reason is one of:
    ok                  the signature verified with the operator's key
    no_signature_input  Signature-Agent with no Signature-Input / Signature
    malformed           headers that don't parse, or an unsupported component
    unsupported         not Ed25519, or not tag="web-bot-auth"
    unknown_operator    the named operator isn't in the registry
    unknown_key         a registered operator, but no fetched key with that keyid
    expired             outside created / expires (60 s skew)
    bad_signature       the keys don't verify it for any accepted authority, nor
                        for any of the site's own hosts: made for somewhere else,
                        or not made with the operator's key at all
    host_unconfirmed    it verifies only for one of the site's own hosts, which
                        the request didn't prove (forwarded without the edge's
                        X-Shield-Host): a routing gap, never counted as forged

A request with no Signature-Agent and no signature headers gets no stamp.
"""

from __future__ import annotations

import base64
import re
import time
from typing import Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.kya.registry import _x_bytes, normalize_origin

TAG = "web-bot-auth"
MAX_SKEW_S = 60
MAX_AGE_NO_EXPIRES_S = 3600
MAX_HEADER = 4096

_DERIVED = ("@authority", "@method", "@path", "@query", "@scheme", "@target-uri")
_TOKEN = re.compile(r"^[a-z0-9_*-][a-z0-9_.*-]*$")


def _split_members(value: str) -> list[str]:
    """Top-level members of a structured-field dictionary or list: split on
    commas outside quotes and parentheses."""
    out, buf, depth, quoted, esc = [], [], 0, False, False
    for ch in value:
        if quoted:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                quoted = False
            continue
        if ch == '"':
            quoted = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def _dict(value: str) -> dict[str, str]:
    """label -> raw member value (everything after `label=`)."""
    out = {}
    for m in _split_members(value):
        label, eq, rest = m.partition("=")
        if eq and _TOKEN.match(label.strip()):
            out[label.strip()] = rest.strip()
    return out


def _params(tail: str) -> dict[str, str]:
    """`;created=1;keyid="x"` -> {"created": "1", "keyid": "x"}."""
    return {k: v.strip('"') for k, v in re.findall(r';\s*([a-z][a-z0-9_-]*)=("[^"]*"|-?\d+)', tail)}


def _inner_list(raw: str) -> Optional[tuple[list[str], str]]:
    """`("@authority" "signature-agent";key="sig1");created=1` ->
    (['"@authority"', '"signature-agent";key="sig1"'], ';created=1')."""
    m = re.match(r'^\((.*?)\)(.*)$', raw.strip())
    if not m:
        return None
    items = re.findall(r'"[^"]+"(?:;[a-z]+="[^"]*")*', m.group(1))
    if "".join(items).replace(" ", "") != m.group(1).replace(" ", ""):
        return None
    return items, m.group(2)


def _agents(header: str) -> dict[str, str]:
    """'' -> URL for the string form, label -> URL for the dictionary form."""
    h = header.strip()
    if h.startswith('"') and h.endswith('"') and h.count('"') == 2:
        return {"": h[1:-1]}
    return {k: v[1:-1] for k, v in _dict(h).items() if v.startswith('"') and v.endswith('"')}


def _claimed(agents: dict[str, str]) -> str:
    first = next(iter(agents.values()), "")
    return normalize_origin(first) or first[:200]


def check(headers, *, authorities: Iterable[str], method: str = "GET", path: str = "/",
          query: str = "", scheme: str = "https", keys: dict, names: Optional[dict] = None,
          now: Optional[float] = None, unconfirmed: Iterable[str] = ()) -> Optional[dict]:
    """Verify a request's Web Bot Auth signature. `headers` is any mapping
    with case-insensitive get (Starlette's, or a dict with lower-case keys);
    `keys` is registry.snapshot()["keys"]; `authorities` are the hosts the
    request may have been signed for (see the collector)."""
    get = (lambda n: headers.get(n) or "")
    agent_hdr = get("signature-agent")[:MAX_HEADER]
    sig_input, sig_hdr = get("signature-input")[:MAX_HEADER], get("signature")[:MAX_HEADER]
    if not agent_hdr and not sig_input and not sig_hdr:
        return None
    agents = _agents(agent_hdr) if agent_hdr else {}

    def stamp(reason: str, agent: str = "") -> dict:
        a = agent or _claimed(agents)
        out = {"agent": a, "verified": reason == "ok", "reason": reason}
        if names and a in names:
            out["name"] = names[a]
        return out

    if not sig_input or not sig_hdr:
        return stamp("no_signature_input")
    inputs, sigs = _dict(sig_input), _dict(sig_hdr)
    # The Web Bot Auth signature among possibly several.
    label = next((l for l, v in inputs.items() if _params((_inner_list(v) or ([], ""))[1]).get("tag") == TAG), None)
    if label is None:
        return stamp("unsupported" if inputs else "malformed")
    parsed = _inner_list(inputs[label])
    raw_sig = sigs.get(label, "")
    if parsed is None or not (raw_sig.startswith(":") and raw_sig.endswith(":")):
        return stamp("malformed")
    covered, tail = parsed
    p = _params(tail)
    if p.get("alg", "ed25519") != "ed25519":
        return stamp("unsupported")
    try:
        signature = base64.b64decode(raw_sig[1:-1], validate=True)
        created = int(p["created"])
        expires = int(p["expires"]) if "expires" in p else created + MAX_AGE_NO_EXPIRES_S
    except (KeyError, ValueError):
        return stamp("malformed")

    # Which operator: the signature-agent member the signature covers.
    url = None
    for cid in covered:
        if cid.startswith('"signature-agent"'):
            k = re.search(r';key="([^"]+)"', cid)
            url = agents.get(k.group(1) if k else "")
            if url is None:
                return stamp("malformed")
    if url is None:
        url = next(iter(agents.values()), "")
    origin = normalize_origin(url)
    if not origin:
        return stamp("malformed" if url else "unknown_operator", url[:200])
    if names is not None and origin not in names:
        return stamp("unknown_operator", origin)
    jwk = (keys.get(origin) or {}).get(p.get("keyid", ""))
    if jwk is None:
        return stamp("unknown_key" if (names is None or origin in names) else "unknown_operator", origin)
    now = time.time() if now is None else now
    if created > now + MAX_SKEW_S or expires < now - MAX_SKEW_S or expires < created:
        return stamp("expired", origin)
    raw_key = _x_bytes(jwk.get("x"))
    if raw_key is None:
        return stamp("unknown_key", origin)
    pub = Ed25519PublicKey.from_public_bytes(raw_key)
    params_value = inputs[label]

    def verifies(authority: str) -> Optional[bool]:
        """True or False, or None for an unsupported component."""
        lines = []
        for cid in covered:
            name = cid.split(";", 1)[0].strip('"')
            if name == "@authority":
                v = authority
            elif name == "@method":
                v = method.upper()
            elif name == "@path":
                v = path or "/"
            elif name == "@query":
                v = "?" + (query or "")
            elif name == "@scheme":
                v = scheme.lower()
            elif name == "@target-uri":
                v = f"{scheme.lower()}://{authority}{path or '/'}" + (f"?{query}" if query else "")
            elif name == "signature-agent":
                v = f'"{url}"'
            elif name.startswith("@") or ";" in cid:
                return None
            else:
                v = get(name).strip()
            lines.append(f"{cid}: {v}")
        lines.append(f'"@signature-params": {params_value}')
        try:
            pub.verify(signature, "\n".join(lines).encode())
            return True
        except (InvalidSignature, ValueError):
            return False

    def hosts(values):
        return list(dict.fromkeys(a.strip().lower() for a in values if a and a.strip()))

    trusted = hosts(authorities)
    for authority in trusted:
        ok = verifies(authority)
        if ok is None:
            return stamp("malformed", origin)
        if ok:
            return stamp("ok", origin)
    for authority in hosts(unconfirmed):
        if authority not in trusted and verifies(authority):
            return stamp("host_unconfirmed", origin)
    return stamp("bad_signature", origin)
