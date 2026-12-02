"""The OCR bench's stub run works in CI (docs/specs/image-upload-ocr.md, task 0).

The real run needs a model and is run by an operator; this keeps the drawing,
decoding and scoring plumbing from rotting.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_stub_run_passes_and_writes_results(tmp_path):
    out = tmp_path / "bench"
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "image_ocr_bench.py"), "--out", str(out), "--stub"],
                       capture_output=True, text=True, timeout=120, cwd=ROOT)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "GATE" in p.stdout and "PASS" in p.stdout
    rows = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    assert len(rows) >= 18
    assert {r["variant"] for r in rows} >= {"screenshot", "photo", "lowres", "no_text"}
    assert all(not r["error"] for r in rows)


def test_real_run_refuses_without_a_model(tmp_path, monkeypatch):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "image_ocr_bench.py"), "--out", str(tmp_path / "b")],
                       capture_output=True, text=True, timeout=60, cwd=ROOT, env=env)
    assert p.returncode == 2 and "LLM_BACKEND_URL" in p.stderr
