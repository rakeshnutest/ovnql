"""IDF laziness, opt-in/out, demo/snapshot, and pure-python parity."""
import json, gzip, os, tempfile
from pathlib import Path
from unittest.mock import patch
import pytest
from ovnql import idf as idf_mod
from ovnql.idf import IdfSource

def _fake_probe(tmp: Path):
    import importlib.util, pathlib
    spec = importlib.util.spec_from_file_location("test_idf_enrich", str(pathlib.Path(__file__).parent / "test_idf_enrich.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod._fake_probe(tmp)

def test_no_idf_flag_disables_enrichment(tmp_path):
    probe = tmp_path / "probe"; probe.mkdir()
    _fake_probe(probe)
    from ovnql.cli import _enrich_idf
    idx = IdfSource(probe_dirs=[probe]).load()
    rows = [{"port": "port_006c392c-0c2f-4751-9413-69a4727556ca", "plain_ips": [], "switch": "network_sub-uuid-1"}]
    names = ["port", "plain_ips", "switch"]
    with patch.object(idf_mod, "IdfSource", lambda probe_dirs=None, idfcli_candidates=None, snapshot_data=None: type("FakeSrc", (), {"load": lambda self, types=None, force=False: idx, "available": lambda self: True})()):
        from types import SimpleNamespace
        opts = SimpleNamespace(with_idf=False, no_idf=True, demo=False, snapshot=None, show_sql=False)
        eng = SimpleNamespace(is_ic=False, warnings=[])
        _enrich_idf(["show", "ports"], rows, names, opts, eng)
    # with --no-idf, vm should stay None/default, not enriched
    assert rows[0].get("vm") in (None, "-", []) or rows[0].get("vm") != "pc1_nf_vm1"

def test_demo_never_enriches(tmp_path):
    probe = tmp_path / "probe"; probe.mkdir()
    _fake_probe(probe)
    from ovnql.cli import _enrich_idf
    idx = IdfSource(probe_dirs=[probe]).load()
    rows = [{"port": "port_006c392c-0c2f-4751-9413-69a4727556ca", "plain_ips": [], "switch": "network_sub-uuid-1"}]
    names = ["port", "plain_ips", "switch"]
    with patch.object(idf_mod, "IdfSource", lambda probe_dirs=None, idfcli_candidates=None, snapshot_data=None: type("FakeSrc", (), {"load": lambda self, types=None, force=False: idx, "available": lambda self: True})()):
        from types import SimpleNamespace
        opts = SimpleNamespace(with_idf=False, no_idf=False, demo=True, snapshot=None, show_sql=False)
        eng = SimpleNamespace(is_ic=False, warnings=[])
        _enrich_idf(["show", "ports"], rows, names, opts, eng)
    assert rows[0].get("vm") != "pc1_nf_vm1"

def test_snapshot_without_idf_does_not_fallback_to_live(tmp_path, monkeypatch):
    # snapshot without IDF + no --with-idf should not enrich even if live probe exists
    probe = tmp_path / "probe"; probe.mkdir()
    _fake_probe(probe)
    # set env to point at our fake probe for live check, but snapshot path should still not use it
    monkeypatch.setenv("OVNQL_IDF_PROBE_DIR", str(probe))
    from ovnql.cli import _enrich_idf
    # pretend live is available
    assert IdfSource().available()
    rows = [{"port": "port_006c392c-0c2f-4751-9413-69a4727556ca", "plain_ips": [], "switch": "network_sub-uuid-1"}]
    names = ["port", "plain_ips", "switch"]
    from types import SimpleNamespace
    opts = SimpleNamespace(with_idf=False, no_idf=False, demo=False, snapshot="/tmp/fake.json.gz", show_sql=False)
    eng = SimpleNamespace(is_ic=False, warnings=[])
    # engine has no _snapshot_idf
    _enrich_idf(["show", "ports"], rows, names, opts, eng)
    assert rows[0].get("vm") != "pc1_nf_vm1"
    monkeypatch.delenv("OVNQL_IDF_PROBE_DIR", raising=False)

def test_snapshot_with_idf_roundtrip_via_idfsource(tmp_path):
    probe = tmp_path / "probe"; probe.mkdir()
    _fake_probe(probe)
    idx = IdfSource(probe_dirs=[probe]).load()
    # simulate snapshot entities blob
    snap_entities = idx["_raw"]
    src = IdfSource(snapshot_data=snap_entities)
    assert src.available()
    idx2 = src.load()
    assert idx2["vm_by_uuid"]["54ce270f-0316-4230-5921-3b00fc66337a"]["vm_name"] == "pc1_nf_vm1"

def test_pure_python_parity_auto_and_no_idf(tmp_path, monkeypatch):
    # pure python _idf_for should respect --no-idf
    probe = tmp_path / "probe"; probe.mkdir()
    _fake_probe(probe)
    monkeypatch.setenv("OVNQL_IDF_PROBE_DIR", str(probe))
    from ovnql.pyengine import _idf_for
    from types import SimpleNamespace
    opts_no = SimpleNamespace(no_idf=True, with_idf=False, demo=False, snapshot=None, show_sql=False, is_ic=False)
    eng = SimpleNamespace(is_ic=False, _snapshot_idf=None, warnings=[])
    assert _idf_for(opts_no, eng) == {}
    opts_auto = SimpleNamespace(no_idf=False, with_idf=False, demo=False, snapshot=None, show_sql=False)
    # auto should find live probe
    live = _idf_for(opts_auto, eng)
    assert live.get("vm_by_uuid")
    monkeypatch.delenv("OVNQL_IDF_PROBE_DIR", raising=False)

def test_snapshot_idf_via_cli_enrich(tmp_path):
    probe = tmp_path / "probe"; probe.mkdir()
    _fake_probe(probe)
    idx = IdfSource(probe_dirs=[probe]).load()
    snap_entities = idx["_raw"]
    from ovnql.cli import _enrich_idf
    rows = [{"port": "port_006c392c-0c2f-4751-9413-69a4727556ca", "plain_ips": [], "switch": "network_sub-uuid-1"}]
    names = ["port", "plain_ips", "switch"]
    from types import SimpleNamespace
    opts = SimpleNamespace(with_idf=True, no_idf=False, demo=False, snapshot="/tmp/fake.json.gz", show_sql=False)
    eng = SimpleNamespace(is_ic=False, warnings=[], _snapshot_idf=snap_entities)
    _enrich_idf(["show", "ports"], rows, names, opts, eng)
    assert rows[0]["vm"] == "pc1_nf_vm1"
    assert eng._snapshot_idf is not None
