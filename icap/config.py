"""Configuration for the ICAP adapter, read once from the environment.

Env flags are the operator's only interface (§6 of the spec).
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field

# Destinations we inspect. Suffix-matched, so "openai.com" covers
# api.openai.com and chat.openai.com. Deliberately a list of AI providers
# rather than "everything": traffic we never see is traffic we can never leak,
# and this list is the sentence a works council reads.
DEFAULT_AI_HOSTS: tuple[str, ...] = (
    # Web apps. These are where employees actually paste things, and several
    # do not share a domain with the vendor's API: chatgpt.com is not
    # openai.com, and missing it means missing most ChatGPT usage.
    "chatgpt.com",
    "claude.ai",
    "gemini.google.com",
    "copilot.microsoft.com",
    # Consumer Copilot moved here: copilot.microsoft.com 301s to it (2026-12).
    "copilot.com",
    # Microsoft 365 Copilot Chat on the web moved here (2026-12).
    "copilot.cloud.microsoft",
    "perplexity.ai",
    "grok.com",
    "deepseek.com",
    "meta.ai",
    "poe.com",
    # APIs.
    "openai.com",
    "anthropic.com",
    "generativelanguage.googleapis.com",
    "githubcopilot.com",
    "api.cohere.ai",
    "mistral.ai",
    "api.groq.com",
    "api.x.ai",
    "openrouter.ai",
    # ChatGPT's file uploads and downloads (files.oaiusercontent.com) and
    # its web assets (cdn.oaistatic.com), used by the web app and ChatGPT Desktop.
    "oaiusercontent.com",
    "oaistatic.com",
)

# Never inspected, and never even routed to the proxy. Categories where
# decryption is a legal problem rather than a technical one, plus the client
# certificate endpoints that break outright under interception. Operators
# extend this list; they should not have to think of it first.
DEFAULT_BYPASS_HOSTS: tuple[str, ...] = (
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "paypal.com",
    "workday.com",
    "adp.com",
    "okta.com",
    "onelogin.com",
    "duosecurity.com",
)

# Bodies above this are not screened (spec §7: "do not block what we did not
# read"). Bodies above HARD_BODY_CAP are not even drained -- the connection is
# closed, because a client streaming gigabytes at an inspection service is
# either broken or hostile.
DEFAULT_MAX_BODY = 1 * 1024 * 1024
HARD_BODY_CAP = 64 * 1024 * 1024


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _host_list(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(name, "")
    parsed = tuple(h.strip().lower() for h in raw.split(",") if h.strip())
    return parsed or default


#: The host Microsoft 365 Copilot puts its chat socket on. Not an AI host: it is
#: Microsoft 365's shared backend and also carries Outlook, calendar and
#: people-search APIs, so screening it is opt-in (SHIELD_M365_COPILOT) and off
#: by default. See docs/spec-copilot-coverage.md §5.
M365_COPILOT_HOST = "substrate.office.com"


def _copilot_env() -> dict:
    """WebSocket routing, plus the M365 Copilot opt-in.

    `SHIELD_WS_HOSTS` is the explicit routed set. `SHIELD_M365_COPILOT=1` adds
    substrate.office.com to it -- routing M365 Copilot's socket to shield-ws
    without decrypting substrate's mail traffic through Squid, because
    shield-ws terminates it directly.
    """
    ws_hosts = list(_host_list("SHIELD_WS_HOSTS", ()))
    if _env_bool("SHIELD_M365_COPILOT", False) and M365_COPILOT_HOST not in ws_hosts:
        ws_hosts.append(M365_COPILOT_HOST)
    return {
        "ws_hosts": tuple(ws_hosts),
        "ws_pac_proxy": os.environ.get("SHIELD_WS_PAC_PROXY", "127.0.0.1:3129").strip(),
    }


_LOCAL_HOSTS = frozenset({"localhost", "host.docker.internal", "host.containers.internal"})


def _is_local(host: str) -> bool:
    """True for addresses where plaintext carries no meaningful exposure."""
    host = host.split("@")[-1].split(":")[0].strip("[]").lower()
    if host in _LOCAL_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private or addr.is_link_local


def _api_base(raw: str) -> str:
    """Normalise the data plane URL, upgrading public plaintext to TLS.

    `http://api.guardrails.votal.ai` answers 301 to https. Following that
    redirect would mean putting the tenant key on the wire in plaintext first,
    and httpx does not follow redirects by default anyway, so the fetch would
    fail with a confusing parse error instead.

    Loopback and private addresses are left alone. Upgrading those breaks
    every local test rig against a plaintext stub, and produces a TLS error
    ("WRONG_VERSION_NUMBER") that says nothing about the cause. Secure by
    default has to stop short of unusable on a laptop.
    """
    base = (raw or "").strip().rstrip("/")
    if not base.startswith("http://"):
        return base

    host = base[len("http://"):].split("/", 1)[0]
    if _is_local(host):
        return base

    upgraded = "https://" + base[len("http://"):]
    import logging

    logging.getLogger("shield.icap").warning(
        "SHIELD_API_BASE was http://; using %s instead. The tenant key must "
        "never traverse plaintext.", upgraded,
    )
    return upgraded


def redact_path(path: str) -> str:
    """A request path safe to log: the query string dropped, not recorded.

    Squid strips these with `strip_query_terms`; our services must match it,
    because AI providers routinely put credentials in the query. Measured:
    claude.ai's telemetry carries `?dd-api-key=...`, and Microsoft 365 Copilot's
    chat socket carries a full Entra `access_token=...` in the URL. A log line
    is not a place either belongs, so the whole query is replaced rather than
    filtered by key name -- a filter is a list of the leaks you already know.
    """
    if not path:
        return "-"
    base, sep, _ = path.partition("?")
    return base + "?<redacted>" if sep else base


def _read_secret(name: str) -> str:
    """Read a credential from `<NAME>_FILE` if present, else `<NAME>`.

    The file form is what a Docker or Kubernetes secret mount gives you, and it
    keeps the tenant key out of `docker inspect` and the process environment.
    """
    path = os.environ.get(name + "_FILE")
    if path:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return ""
    return os.environ.get(name, "").strip()


def _parse_cidrs(raw: str) -> tuple:
    nets = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return tuple(nets)


@dataclass
class IcapConfig:
    """Adapter settings. Construct with `IcapConfig.from_env()` in production."""

    mode: str = "monitor"                 # monitor | enforce
    preview: int = 4096
    max_body: int = DEFAULT_MAX_BODY
    hard_body_cap: int = HARD_BODY_CAP
    options_ttl: int = 300
    ai_hosts: tuple[str, ...] = DEFAULT_AI_HOSTS
    allowed_clients: tuple = field(default_factory=lambda: _parse_cidrs("0.0.0.0/0,::/0"))
    # Fallback payload for the ISTag header, used until a policy bundle
    # loads. Once one has, PolicyCache.version supplies the bundle version.
    version: str = "pr1"

    # Shield data plane. Tier 1 pulls its rule bundle from here; Tier 2
    # screens against it.
    api_base: str = "https://api.guardrails.votal.ai"
    api_key: str = ""
    proxy_token: str = ""          # bearer for a fronting proxy (RunPod topology)
    bundle_poll_s: int = 300
    bundle_timeout_s: float = 10.0
    # v1 cannot rewrite request bodies (spec §5), so a `redact` rule resolves to
    # one of these. Default `pass`: a redact rule was not written to block, and
    # silently upgrading it to a block would surprise the operator.
    redact_fallback: str = "pass"
    # Ceiling on local rule evaluation. A tenant regex that cannot finish inside
    # this on an already-capped body is a broken pattern, not a verdict.
    scan_timeout_ms: int = 250

    # Tier 2. Off the request path by default: a cloud screen measures 14-20s,
    # which no ICAP transaction can absorb.
    sync_screen: bool = False
    screen_timeout_s: float = 30.0
    telemetry_queue: int = 1000
    telemetry_workers: int = 4
    # Only has teeth in sync mode, where the operator has deliberately put
    # Shield on the request path. In the default async mode, Shield being
    # unreachable degrades Tier 2 to nothing and never blocks browsing.
    fail_open: bool = False

    # The tenant this deployment is FOR, as SecOps understands it. Optional,
    # and never used to select a tenant -- the API key does that, server-side.
    # Setting it turns an assumption into a check: if the key resolves to a
    # different tenant, that fleet is about to be governed by someone else's
    # policy, and the adapter refuses the bundle instead of applying it.
    expect_tenant: str = ""

    # ICAPS. Plain ICAP is cleartext, which is fine on a gateway's own subnet
    # and indefensible anywhere else: the payload is decrypted employee
    # prompts. Any deployment where the gateway reaches this over a network
    # you do not control must set these. Squid speaks it as `icaps://`.
    tls_cert: str = ""
    tls_key: str = ""
    # Client certificate CA. When set, a gateway must present a certificate
    # signed by it, which is what makes a hosted endpoint authenticated rather
    # than merely encrypted.
    tls_client_ca: str = ""

    # PAC generation (mode A, bundled Squid). `pac_proxy` is Squid's address as
    # the BROWSER sees it, not the ICAP port.
    pac_proxy: str = "127.0.0.1:3128"
    # "PROXY" for the plaintext Squid port (in-VPC Mode A), or "HTTPS" for a
    # public proxy reached over TLS and requiring a client certificate (laptop
    # fleet, docs/spec-swg-public-proxy.md). It is the PAC return keyword: an
    # `HTTPS` proxy makes the browser->proxy hop itself TLS, so the device's
    # client cert is not sent in the clear.
    pac_proxy_scheme: str = "PROXY"
    bypass_hosts: tuple[str, ...] = DEFAULT_BYPASS_HOSTS

    # WebSocket screening routing (docs/spec-websocket-inspection.md task 5, and
    # docs/spec-copilot-coverage.md). Hosts in `ws_hosts` are sent by the PAC to
    # `ws_pac_proxy` (shield-ws on 3129) instead of Squid, because a socket
    # prompt is invisible to the ICAP path. A host routed there gets BOTH its
    # REST and its socket traffic screened by shield-ws, since a PAC selects by
    # host and cannot split by path.
    ws_hosts: tuple[str, ...] = ()
    ws_pac_proxy: str = "127.0.0.1:3129"

    @classmethod
    def from_env(cls) -> "IcapConfig":
        return cls(
            mode="enforce" if os.environ.get("SHIELD_ICAP_MODE", "monitor").strip().lower() == "enforce" else "monitor",
            preview=_env_int("SHIELD_ICAP_PREVIEW", 4096),
            max_body=_env_int("SHIELD_ICAP_MAX_BODY", DEFAULT_MAX_BODY),
            options_ttl=_env_int("SHIELD_ICAP_OPTIONS_TTL", 300),
            ai_hosts=_host_list("SHIELD_ICAP_AI_HOSTS", DEFAULT_AI_HOSTS),
            allowed_clients=_parse_cidrs(os.environ.get("SHIELD_ICAP_ALLOWED_CLIENTS", "0.0.0.0/0,::/0")),
            version=os.environ.get("SHIELD_ICAP_VERSION", "pr1"),
            api_base=_api_base(os.environ.get("SHIELD_API_BASE", "https://api.guardrails.votal.ai")),
            api_key=_read_secret("SHIELD_API_KEY"),
            proxy_token=_read_secret("SHIELD_PROXY_TOKEN"),
            bundle_poll_s=_env_int("SHIELD_ICAP_BUNDLE_POLL_S", 300),
            redact_fallback=(
                "block"
                if os.environ.get("SHIELD_ICAP_REDACT_FALLBACK", "pass").strip().lower() == "block"
                else "pass"
            ),
            scan_timeout_ms=_env_int("SHIELD_ICAP_SCAN_TIMEOUT_MS", 250),
            sync_screen=_env_bool("SHIELD_ICAP_SYNC_SCREEN", False),
            screen_timeout_s=float(_env_int("SHIELD_ICAP_SCREEN_TIMEOUT_S", 30)),
            telemetry_queue=_env_int("SHIELD_ICAP_TELEMETRY_QUEUE", 1000),
            telemetry_workers=max(1, _env_int("SHIELD_ICAP_TELEMETRY_WORKERS", 4)),
            fail_open=_env_bool("SHIELD_ICAP_FAIL_OPEN", False),
            expect_tenant=os.environ.get("SHIELD_ICAP_EXPECT_TENANT", "").strip(),
            tls_cert=os.environ.get("SHIELD_ICAP_TLS_CERT", "").strip(),
            tls_key=os.environ.get("SHIELD_ICAP_TLS_KEY", "").strip(),
            tls_client_ca=os.environ.get("SHIELD_ICAP_TLS_CLIENT_CA", "").strip(),
            pac_proxy=os.environ.get("SHIELD_ICAP_PAC_PROXY", "127.0.0.1:3128").strip(),
            pac_proxy_scheme=("HTTPS" if os.environ.get("SHIELD_ICAP_PAC_SCHEME", "PROXY").strip().upper() == "HTTPS" else "PROXY"),
            bypass_hosts=_host_list("SHIELD_ICAP_BYPASS_HOSTS", DEFAULT_BYPASS_HOSTS),
            **_copilot_env(),
        )

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    def ssl_context(self):
        """Server-side TLS for the ICAP listener, or None for plain ICAP."""
        if not self.tls_enabled:
            return None
        import ssl

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.tls_cert, self.tls_key)
        if self.tls_client_ca:
            # A hosted endpoint must know WHICH gateway is calling, not just
            # that the channel is encrypted. Required, not optional: an
            # optional client certificate authenticates nobody.
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(self.tls_client_ca)
        return ctx

    def client_allowed(self, ip: str | None) -> bool:
        """Defense in depth for §5: port 1344 must only be reachable by the SWG.

        An unknown peer (no address on the transport) is refused rather than
        allowed -- the allowlist is a security control, so it fails closed.
        """
        if not self.allowed_clients:
            return True
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.allowed_clients)

    @staticmethod
    def _host_matches(host: str | None, entries: tuple[str, ...]) -> bool:
        if not host:
            return False
        h = host.strip().lower()
        # Strip a port, taking care not to mangle a bracketed IPv6 literal.
        if h.startswith("["):
            h = h[1:].split("]", 1)[0]
        elif h.count(":") == 1:
            h = h.split(":", 1)[0]
        return any(h == entry or h.endswith("." + entry) for entry in entries)

    def is_ai_host(self, host: str | None) -> bool:
        """Suffix match on the inspected Host header, port stripped."""
        return self._host_matches(host, self.ai_hosts)

    def screens_host(self, host: str | None) -> bool:
        """Whether shield-ws should inspect this host's messages.

        The routed WS set as well as the AI list: a host the PAC sends to
        shield-ws (e.g. substrate.office.com under the M365 opt-in) is one this
        service is meant to screen, even though it is not on the ICAP AI list.
        """
        return self.is_ai_host(host) or self._host_matches(host, self.ws_hosts)
