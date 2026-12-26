"""The static pack must open from disk: one file, embedded data, no network."""
import json
import re
from pathlib import Path

from scripts.export_static import build


def test_static_pack_is_self_contained(tmp_path):
    out = build(tmp_path / "site")
    html = Path(out["index"]).read_text(encoding="utf-8")
    assert out["bytes"] > 20_000
    # No external resource may be referenced, or opening the file offline breaks.
    assert not re.search(r'<script[^>]+src=', html)
    assert not re.search(r'<link[^>]+href=', html)
    assert "http://" not in html.split("<script id=\"payload\"")[0]
    payload = re.search(r'<script id="payload" type="application/json">(.*?)</script>', html, re.S)
    assert payload, "the data must be embedded"
    data = json.loads(payload.group(1))
    assert len(data["attacks"]["attacks"]) == 5
    assert len(data["realdata"]["incidents"]) == 3
    assert data["coverage"]["rows"] and data["explainer"]["signals"]
    for title in ("YouTube", "Verizon", "Vodafone"):
        assert any(title in i["title"] for i in data["realdata"]["incidents"])
    assert (tmp_path / "site" / "data.json").is_file()


def test_static_pack_renders_every_section(tmp_path):
    out = build(tmp_path / "site")
    html = Path(out["index"]).read_text(encoding="utf-8")
    for anchor in ("attacks", "coverage", "compare", "detection", "realdata", "benchmark",
                   "replay", "scenarios", "provenance"):
        assert f'id="{anchor}"' in html or f'#{anchor}' in html
