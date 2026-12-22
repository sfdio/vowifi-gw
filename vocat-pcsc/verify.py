"""Check source alignment, profile schema and conservative MVNO selection."""
import importlib.util
import json
import sys
from pathlib import Path

base = Path(__file__).resolve().parent
root = base / ("duplex-source" if sys.argv[1:] == ["duplex"] else "source")
if root.name == "duplex-source":
    assert "VOCAT_PCSC_MANUAL=1" in (root / "Dockerfile.pcsc-hd").read_text()
    assert "90c508432acc45e45a580f4ee7cae89b7e624ec7" in (root / "MODIFICATIONS").read_text()
    assert (root / "internal/vowifi/ims/duplex_dialog_test.go").is_file()
registry = base.parent / "core/internal/vowifi/carrier/data"
assert len(list((registry / "profiles").glob("*.yaml"))) == 676
assert len(list((registry / "selectors").glob("*.yaml"))) == 853
rows = json.loads((root / "internal/vowifi/nekoko.json").read_text())
assert rows
for row in rows:
    assert set(row) == {"id", "match", "epdg", "mode"}
    assert row["match"]["require_home_plmn"] is True
    assert row["mode"] is None or row["mode"] in range(9)
assert any(r["id"] == "apple_tmobile_us" and r["mode"] == 8 for r in rows)
assert any(r["id"] == "apple_vodafone_uk" and r["epdg"].startswith("epdg.epc.mnc015.") for r in rows)
spec = importlib.util.spec_from_file_location("parser", root / "scripts/nekoko_profiles.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
assert mod.selector("23415", {}, {"conditions": [{"field": "unknown"}]}) is None
assert mod.selector("23415", {}, {"conditions": [{"field": "gid1", "match": "prefix", "value": "C1"}]})["gid1_prefixes"] == ["C1"]
assert mod.selector("23415", {}, {"conditions": []}) is None
assert mod.selector("23415", {"generic": True}, {"raw": "23415", "vowifi_imsi": "unused"}) is None
print(f"Profiles=676, selectors=853, compatible rows={len(rows)}, distinct bundles={len({r['id'] for r in rows})}")
