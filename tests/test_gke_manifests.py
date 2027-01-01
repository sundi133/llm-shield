"""The Google Kubernetes Engine overlay (docs/specs/gemini-data-plane-backend.md, task 2).

Rendered with the Kustomize built into kubectl; no cluster is contacted.
"""
import re
import shutil

import pytest
import yaml

from tests.test_openshift_manifests import (
    CLUSTER_SCOPED, ROOT, TREE, _build, _container, _deployments, _endpoint, _env, _KUSTOMIZE,
    _one, _referenced_secrets)

pytestmark = pytest.mark.skipif(_KUSTOMIZE is None, reason="needs kubectl or oc for `kustomize`")
GKE = TREE / "overlays" / "gke"
GUIDE = (ROOT / "docs" / "data-plane-gemini.md").read_text()


@pytest.fixture(scope="module")
def docs():
    return _build(GKE)


def test_no_openshift_objects_secrets_or_cluster_scope(docs):
    assert not [d for d in docs if "openshift.io" in d["apiVersion"]]
    kinds = {d["kind"] for d in docs}
    assert "Secret" not in kinds and not kinds & CLUSTER_SCOPED
    assert all("namespace" not in d["metadata"] for d in docs)


def test_routes_from_an_added_component_are_removed_too(tmp_path):
    shutil.copytree(TREE, tmp_path / "openshift")
    k = tmp_path / "openshift/overlays/gke/kustomization.yaml"
    line, text = "  - ../../components/redis-auth\n", k.read_text()
    assert text.count(line) == 1
    k.write_text(text.replace(line, line + "  - ../../components/agent-detection\n"))
    built = _build(k.parent)
    assert "shield-agd-collector" in _deployments(built)
    assert not [d for d in built if d["kind"] == "Route"]


@pytest.mark.parametrize("name, secret", [("shield-guardrail", "shield-guardrail"),
                                          ("shield-admin", "shield-admin-secrets")])
def test_both_planes_use_gemini_with_the_pod_identity(docs, name, secret):
    dep = _one(docs, "Deployment", name)
    c = _container(dep)
    assert _env(c)["LLM_BACKEND_TYPE"] == "vertex_ai"
    assert dep["spec"]["template"]["spec"]["serviceAccountName"] == "shield-gemini"
    config = next(d["metadata"]["name"] for d in docs if d["kind"] == "ConfigMap")
    assert {"configMapRef": {"name": config}} in c["envFrom"]
    assert {"secretRef": {"name": secret}} in c["envFrom"]
    assert "nvidia.com/gpu" not in c["resources"].get("limits", {})
    _one(docs, "ServiceAccount", "shield-gemini")


def test_the_rest_of_the_guard_settings_are_kept(docs):
    env = _env(_container(_one(docs, "Deployment", "shield-guardrail")))
    assert env["SHIELD_GUARD_REQUIRE_KEY"] == "enforce" and env["SKIP_VLLM"] == "true"
    assert env["PORT"] == "8080" and env["WORKERS"] == "4"
    assert "--requirepass" in _container(_one(docs, "Deployment", "redis"))["args"]


def test_startup_refuses_the_placeholder_and_accepts_a_project(docs, monkeypatch):
    from core.model_providers import google
    settings = _endpoint(docs)
    assert settings["GOOGLE_CLOUD_LOCATION"] == "asia-south1" and "LLM_BACKEND_URL" not in settings
    for k in ("LLM_BACKEND_URL", "LLM_BACKEND_AUTH", "LLM_GEMINI_THINKING"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LLM_BACKEND_TYPE", "vertex_ai")
    for k, v in settings.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(google, "_refresh", lambda: "token")
    errors = google.config_errors()
    assert len(errors) == 1 and errors[0].startswith("GOOGLE_CLOUD_PROJECT")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "my-project-1")
    assert google.config_errors() == []


def test_the_load_balancer_is_internal_and_https_only(docs):
    ing = _one(docs, "Ingress", "shield")
    notes = ing["metadata"]["annotations"]
    assert notes["kubernetes.io/ingress.class"] == "gce-internal"
    assert notes["kubernetes.io/ingress.allow-http"] == "false"
    assert ing["spec"]["tls"] == [{"secretName": "shield-tls"}]
    rules = ing["spec"]["rules"]
    assert all(r["host"].endswith(".invalid") for r in rules), "placeholders the customer must set"
    services = [r["http"]["paths"][0]["backend"]["service"] for r in rules]
    assert [s["name"] for s in services] == ["shield-guardrail", "shield-admin"]
    for s in services:
        ports = [p["name"] for p in _one(docs, "Service", s["name"])["spec"]["ports"]]
        assert s["port"]["name"] in ports
    assert not [d for d in docs if d["kind"] == "Service"
                and d["spec"].get("type", "ClusterIP") != "ClusterIP"]


def test_the_load_balancer_waits_for_long_checks_and_ready_pods(docs):
    spec = _one(docs, "BackendConfig", "shield")["spec"]
    assert spec["timeoutSec"] == 120
    check = spec["healthCheck"]
    assert (check["requestPath"], check["port"]) == ("/health/ready", 8080)
    assert check["timeoutSec"] <= check["checkIntervalSec"]
    for name in ("shield-guardrail", "shield-admin"):
        notes = _one(docs, "Service", name)["metadata"]["annotations"]
        assert yaml.safe_load(notes["cloud.google.com/backend-config"]) == {"default": "shield"}
        assert yaml.safe_load(notes["cloud.google.com/neg"]) == {"ingress": True}
    assert "annotations" not in _one(docs, "Service", "redis")["metadata"]


def test_images_are_pinned_from_one_build():
    images = yaml.safe_load((GKE / "kustomization.yaml").read_text())["images"]
    assert {i["name"] for i in images} == {"shield-admin", "shield-cloud", "shield-vllm", "redis"}
    tags = {str(i["newTag"]) for i in images if i["name"].startswith("shield-")}
    assert len(tags) == 1 and re.fullmatch(r"[0-9a-f]{40}|v\d+\.\d+\.\d+", tags.pop())


def test_the_guide_creates_every_secret_and_names_the_identity(docs):
    created = set(re.findall(r"kubectl create secret (?:generic|tls) ([\w-]+)", GUIDE))
    assert _referenced_secrets(docs) | {"shield-tls"} <= created
    assert "/sa/shield-gemini" in GUIDE and "roles/aiplatform.user" in GUIDE
    paths = re.findall(r"kubectl apply -k (\S+)", GUIDE)
    assert paths and all((ROOT / p / "kustomization.yaml").exists() for p in paths)


def test_ci_skips_only_the_kinds_without_a_schema():
    wf = (ROOT / ".github" / "workflows" / "test.yml").read_text()
    assert "openshift/overlays/*/" in wf and "-skip Route,BackendConfig " in wf
