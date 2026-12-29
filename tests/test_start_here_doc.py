"""docs/start-here.md is the first page a cloud customer reads. Every portal
label and error it names must exist, so a portal rename breaks this test
rather than the customer's first ten minutes."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "start-here.md").read_text()
PORTAL = (ROOT / "static" / "tenant.html").read_text()

# Text the page tells the customer to click or read in the portal.
PORTAL_LABELS = [
    "Create an account",
    "Make your first key",
    "An app or server",
    "Managing this workspace's settings",
    "Invite someone",
    "Viewer",
    "Executive Reports",
    "Switch to enforce",
    "Telemetry",
    "People",
]

# Errors the troubleshooting table names, and where they come from.
ERRORS = {
    "missing_tenant_key": "core/middleware.py",
    "invalid_tenant_key": "core/middleware.py",
    "trial_ended": "core/signup/trial.py",
}


def test_page_is_first_in_the_nav():
    assert "nav_order: 0" in DOC
    assert "permalink: /start/" in DOC


def test_portal_labels_exist():
    for label in PORTAL_LABELS:
        assert label in DOC, label
        assert label in PORTAL, f"portal no longer says {label!r}"


def test_errors_exist():
    for code, source in ERRORS.items():
        assert code in DOC, code
        assert code in (ROOT / source).read_text(), f"{source} no longer returns {code}"


def test_routes_named_exist():
    assert "/v1/tenant/me/policy-mode" in DOC
    assert '@router.put("/me/policy-mode")' in (ROOT / "api" / "routes_tenant_self.py").read_text()
    assert '@router.post("/guardrails/output")' in (ROOT / "api" / "routes_classify_output.py").read_text()


def test_no_em_dashes():
    assert "\u2014" not in DOC


def test_entry_pages_link_here():
    for page in ("index.md", "quickstart.md", "getting-started-external-dev.md",
                 "dev-quickstart.md", "signup-and-api-keys.md"):
        assert '"/start/"' in (ROOT / "docs" / page).read_text(), page
