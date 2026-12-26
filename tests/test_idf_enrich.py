"""RED tests for IDF enrichment: VM names, DHCP IPs, human VPC/subnet, SFC decode, pure-Python parity."""
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from ovnql import idf as idf_mod
from ovnql.idf import load_idf, vm_name_for_port, dhcp_ips_for_port, vm_categories_for_uuid, subnet_info, vpc_info


# Build a minimal fake IDF probe directory on disk to test real parsing path
def _fake_probe(tmp: Path):
    # category
    cat = {
        "entity": [
            {
                "entity_guid": {"entity_type_name": "category", "entity_id": "cat-uuid-1", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "fq_name", "value": {"str_value": "pc1_vpc_cat/common_vpc_cat"}},
                    {"name": "name", "value": {"str_value": "common_vpc_cat"}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "category", "entity_id": "cat-uuid-2", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "fq_name", "value": {"str_value": "pc1_vpc_cat/vpc_red_cat"}},
                    {"name": "name", "value": {"str_value": "vpc_red_cat"}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "category", "entity_id": "cat-uuid-blue", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "fq_name", "value": {"str_value": "pc1_vpc_cat/vpc_blue_cat"}},
                    {"name": "name", "value": {"str_value": "vpc_blue_cat"}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "category", "entity_id": "cat-uuid-green", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "fq_name", "value": {"str_value": "pc1_vpc_cat/vpc_green_cat"}},
                    {"name": "name", "value": {"str_value": "vpc_green_cat"}},
                ],
            },
        ]
    }
    # abac
    abac = {
        "entity": [
            {
                "entity_guid": {"entity_type_name": "abac_entity_capability", "entity_id": "abac-1", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "kind", "value": {"str_value": "virtual_network"}},
                    {"name": "kind_id", "value": {"str_value": "c417feea-ea3d-488f-bce0-22aa8e401200"}},
                    {"name": "category_id_list", "value": {"str_list": {"value_list": ["cat-uuid-1", "cat-uuid-2"]}}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "abac_entity_capability", "entity_id": "abac-blue", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "kind", "value": {"str_value": "virtual_network"}},
                    {"name": "kind_id", "value": {"str_value": "f2571bbe-5afb-4d0b-af35-0cedbeda4dfe"}},
                    {"name": "category_id_list", "value": {"str_list": {"value_list": ["cat-uuid-blue", "cat-uuid-1"]}}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "abac_entity_capability", "entity_id": "abac-green", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "kind", "value": {"str_value": "virtual_network"}},
                    {"name": "kind_id", "value": {"str_value": "361bf70e-1538-41a8-85cc-58e13ebbe634"}},
                    {"name": "category_id_list", "value": {"str_list": {"value_list": ["cat-uuid-green", "cat-uuid-1"]}}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "abac_entity_capability", "entity_id": "abac-vpc2", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "kind", "value": {"str_value": "virtual_network"}},
                    {"name": "kind_id", "value": {"str_value": "4673b2e5-17b2-4fcb-b434-732143dcbbdb"}},
                    {"name": "category_id_list", "value": {"str_list": {"value_list": []}}},
                ],
            },
        ]
    }
    # virtual_network: 2 subnets in same VPC
    vn = {
        "entity": [
            {
                "entity_guid": {"entity_type_name": "virtual_network", "entity_id": "sub-uuid-1", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "name", "value": {"str_value": "pc1_vpc_red_inbound_cat_sub"}},
                    {"name": "ipv4_subnet", "value": {"str_value": "192.168.2.0/28"}},
                    {"name": "overlay_network_uuid", "value": {"str_value": "c417feea-ea3d-488f-bce0-22aa8e401200"}},
                    {"name": "category_uuid_list", "value": {"str_list": {"value_list": ["cat-uuid-1"]}}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "virtual_network", "entity_id": "c417feea-ea3d-488f-bce0-22aa8e401200", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "name", "value": {"str_value": "pc1_vpc_red"}},
                    {"name": "is_connected", "value": {"bool_value": True}},
                ],
            },
        ]
    }
    vm = {
        "entity": [
            {
                "entity_guid": {"entity_type_name": "vm", "entity_id": "54ce270f-0316-4230-5921-3b00fc66337a", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "vm_name", "value": {"str_value": "pc1_nf_vm1"}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "vm", "entity_id": "vm-2", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "vm_name", "value": {"str_value": "pc1_vpc_red_inbound_vm2"}},
                ],
            },
        ]
    }
    atlas = {
        "entity": [
            {
                "entity_guid": {"entity_type_name": "atlas_port", "entity_id": "006c392c-0c2f-4751-9413-69a4727556ca", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "hostname", "value": {"str_value": "pc1_nf_vm1"}},
                    {"name": "vm_uuid", "value": {"str_value": "54ce270f-0316-4230-5921-3b00fc66337a"}},
                    {"name": "virtual_nic_uuid", "value": {"str_value": "b32f9268-bf9f-4a07-4ab6-e9b778fb9071"}},
                    {"name": "mac_address", "value": {"str_value": "50:6b:8d:58:8b:e8"}},
                ],
            },
            {
                "entity_guid": {"entity_type_name": "atlas_port", "entity_id": "1392e5d6-02cc-4728-a307-da34b83d84ff", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "hostname", "value": {"str_value": "pc1_vpc_red_inbound_vm2"}},
                    {"name": "vm_uuid", "value": {"str_value": "vm-2"}},
                    {"name": "discovered_ipv4_info_list.ip_address", "value": {"str_list": {"value_list": ["192.168.2.34"]}}},
                    {"name": "subnet_uuid", "value": {"str_value": "sub-uuid-1"}},
                    {"name": "virtual_network_uuid", "value": {"str_value": "sub-uuid-1"}},
                ],
            },
        ]
    }
    vnic = {
        "entity": [
            {
                "entity_guid": {"entity_type_name": "virtual_nic", "entity_id": "b32f9268-bf9f-4a07-4ab6-e9b778fb9071", "tenant_id": ""},
                "attribute_data_map": [
                    {"name": "vm", "value": {"str_value": "54ce270f-0316-4230-5921-3b00fc66337a"}},
                    {"name": "network_function_nic_type", "value": {"str_value": "kIngress"}},
                ],
            }
        ]
    }
    # atlas_virtual_network – canonical VPC names (uuid matches Logical_Router suffix)
    avn = {
        "entity": [
            {
                "entity_guid": {"entity_type_name": "atlas_virtual_network", "entity_id": "c417feea-ea3d-488f-bce0-22aa8e401200", "tenant_id": ""},
                "attribute_data_map": [{"name": "name", "value": {"str_value": "pc1_vpc_red"}}],
            },
            {
                "entity_guid": {"entity_type_name": "atlas_virtual_network", "entity_id": "f2571bbe-5afb-4d0b-af35-0cedbeda4dfe", "tenant_id": ""},
                "attribute_data_map": [{"name": "name", "value": {"str_value": "pc1_vpc_blue"}}],
            },
            {
                "entity_guid": {"entity_type_name": "atlas_virtual_network", "entity_id": "361bf70e-1538-41a8-85cc-58e13ebbe634", "tenant_id": ""},
                "attribute_data_map": [{"name": "name", "value": {"str_value": "pc1_vpc_green"}}],
            },
            {
                "entity_guid": {"entity_type_name": "atlas_virtual_network", "entity_id": "4673b2e5-17b2-4fcb-b434-732143dcbbdb", "tenant_id": ""},
                "attribute_data_map": [{"name": "name", "value": {"str_value": "VPC2"}}],
            },
            {
                "entity_guid": {"entity_type_name": "atlas_virtual_network", "entity_id": "5c8e739e-b753-41fb-9596-d7b5ff8d7336", "tenant_id": ""},
                "attribute_data_map": [{"name": "name", "value": {"str_value": "VPC1"}}],
            },
        ]
    }
    for name, data in [("category", cat), ("abac_entity_capability", abac), ("virtual_network", vn), ("vm", vm), ("atlas_port", atlas), ("virtual_nic", vnic), ("atlas_virtual_network", avn)]:
        (tmp / f"{name}.json").write_text(json.dumps(data))

    return tmp


@pytest.fixture
def fake_idf(tmp_path):
    probe = tmp_path / "probe"
    probe.mkdir(parents=True, exist_ok=True)
    _fake_probe(probe)
    # use IdfSource with explicit probe dir (no global cache)
    from ovnql.idf import IdfSource
    src = IdfSource(probe_dirs=[probe])
    idx = src.load()
    yield idx, probe


def test_vm_name_for_defective_port(fake_idf):
    idx, _ = fake_idf
    assert vm_name_for_port("port_006c392c-0c2f-4751-9413-69a4727556ca", idx) == "pc1_nf_vm1"


def test_dhcp_ip_is_merged(fake_idf):
    idx, _ = fake_idf
    assert dhcp_ips_for_port("port_1392e5d6-02cc-4728-a307-da34b83d84ff", idx) == ["192.168.2.34"]


def test_vpc_human_from_categories(fake_idf):
    idx, _ = fake_idf
    vi = vpc_info("c417feea-ea3d-488f-bce0-22aa8e401200", idx)
    # categories must be full fq_name, not leaves
    assert vi["categories"] == ["pc1_vpc_cat/common_vpc_cat", "pc1_vpc_cat/vpc_red_cat"]
    # human is from atlas_virtual_network, not categories
    assert vi["human"] == "pc1_vpc_red"
    # human must never be a category string
    assert "/" not in vi["human"] and "common_vpc_cat" not in vi["human"] or vi["human"] == "pc1_vpc_red"


def test_vpc_human_for_all_vpcs(fake_idf):
    idx, _ = fake_idf
    # All 5 VPCs from live cluster must resolve via atlas_virtual_network
    assert vpc_info("c417feea-ea3d-488f-bce0-22aa8e401200", idx)["human"] == "pc1_vpc_red"
    assert vpc_info("f2571bbe-5afb-4d0b-af35-0cedbeda4dfe", idx)["human"] == "pc1_vpc_blue"
    assert vpc_info("361bf70e-1538-41a8-85cc-58e13ebbe634", idx)["human"] == "pc1_vpc_green"
    assert vpc_info("4673b2e5-17b2-4fcb-b434-732143dcbbdb", idx)["human"] == "VPC2"
    assert vpc_info("5c8e739e-b753-41fb-9596-d7b5ff8d7336", idx)["human"] == "VPC1"
    # no VPC human should be a category leaf-string
    for uuid in ["c417feea-ea3d-488f-bce0-22aa8e401200", "f2571bbe-5afb-4d0b-af35-0cedbeda4dfe", "361bf70e-1538-41a8-85cc-58e13ebbe634"]:
        human = vpc_info(uuid, idx)["human"]
        assert "," not in human, f"human {human!r} must not be comma-joined categories"
        assert "vpc_blue_cat, common_vpc_cat" not in human


def test_routers_enrichment_never_shows_categories_in_router_column(fake_idf):
    idx, _ = fake_idf
    from ovnql.cli import _enrich_idf
    rows = [
        {"router": "router_c417feea-ea3d-488f-bce0-22aa8e401200", "vpc_uuid": None},
        {"router": "router_f2571bbe-5afb-4d0b-af35-0cedbeda4dfe", "vpc_uuid": None},
        {"router": "router_361bf70e-1538-41a8-85cc-58e13ebbe634", "vpc_uuid": None},
        {"router": "router_4673b2e5-17b2-4fcb-b434-732143dcbbdb", "vpc_uuid": None},
        {"router": "router_5c8e739e-b753-41fb-9596-d7b5ff8d7336", "vpc_uuid": None},
    ]
    names = ["router", "vpc_uuid"]
    with patch.object(idf_mod, "IdfSource", lambda probe_dirs=None, idfcli_candidates=None, snapshot_data=None: type("FakeSrc", (), {"load": lambda self, types=None, force=False: idx, "available": lambda self: True})()):
        from types import SimpleNamespace
        opts = SimpleNamespace(with_idf=True, no_idf=False, demo=False, snapshot=None, show_sql=False)
        eng = SimpleNamespace(is_ic=False, warnings=[])
        _enrich_idf(["show", "routers"], rows, names, opts, eng)
    # router column must be human VPC name, never categories
    assert rows[0]["router"] == "pc1_vpc_red"
    assert rows[1]["router"] == "pc1_vpc_blue"
    assert rows[2]["router"] == "pc1_vpc_green"
    assert rows[3]["router"] == "VPC2"
    assert rows[4]["router"] == "VPC1"
    for r in rows:
        assert "/" not in r["router"], f"router {r['router']!r} must not be fq_name"
        assert "common_vpc_cat" not in r["router"]
        assert "," not in r["router"], f"router {r['router']!r} must not be comma-joined categories"
    # categories live in vpc_categories, not router (VPC2/VPC1 have none)
    assert rows[0]["vpc_categories"] == ["pc1_vpc_cat/common_vpc_cat", "pc1_vpc_cat/vpc_red_cat"]
    assert rows[1]["vpc_categories"] == ["pc1_vpc_cat/vpc_blue_cat", "pc1_vpc_cat/common_vpc_cat"]
    # also verify vpc subnets enrichment path
    assert rows[1]["vpc_uuid"] == "f2571bbe-5afb-4d0b-af35-0cedbeda4dfe"


def test_subnet_human_and_categories(fake_idf):
    idx, _ = fake_idf
    si = subnet_info("sub-uuid-1", idx)
    assert si["name"] == "pc1_vpc_red_inbound_cat_sub"
    assert si["cidr"] == "192.168.2.0/28"


def test_sfc_enrichment_adds_vm_columns(fake_idf):
    idx, probe = fake_idf
    from ovnql.cli import _enrich_idf
    from ovnql.idf import IdfSource
    rows = [
        {"network_function": "network-function_1ebfa145-ba05-4d53-adf3-bd4c0e819061", "inport": "port_006c392c-0c2f-4751-9413-69a4727556ca", "outport": "port_1392e5d6-02cc-4728-a307-da34b83d84ff"},
    ]
    names = ["network_function", "inport", "outport"]
    # patch IdfSource to return our fixture idx
    with patch.object(idf_mod, "IdfSource", lambda probe_dirs=None, idfcli_candidates=None: type("FakeSrc", (), {"load": lambda self, types=None, force=False: idx, "available": lambda self: True})()):
        from types import SimpleNamespace
        opts = SimpleNamespace(with_idf=True, no_idf=False, demo=False, snapshot=None, show_sql=False)
        eng = SimpleNamespace(is_ic=False, warnings=[])
        _enrich_idf(["show", "sfc", "functions"], rows, names, opts, eng)
    assert rows[0]["inport_vm"] == "pc1_nf_vm1"
    assert rows[0]["outport_vm"] == "pc1_vpc_red_inbound_vm2"
    assert rows[0]["network_function_human"] == "pc1_nf_vm1 (1ebfa145…)"

def test_ports_enrichment_defective_port(fake_idf):
    idx, probe = fake_idf
    from ovnql.cli import _enrich_idf
    from types import SimpleNamespace
    rows = [{"port": "port_006c392c-0c2f-4751-9413-69a4727556ca", "plain_ips": [], "switch": "network_sub-uuid-1"}]
    names = ["port", "plain_ips", "switch"]
    with patch.object(idf_mod, "IdfSource", lambda probe_dirs=None, idfcli_candidates=None: type("FakeSrc", (), {"load": lambda self, types=None, force=False: idx, "available": lambda self: True})()):
        opts = SimpleNamespace(with_idf=True, no_idf=False, demo=False, snapshot=None, show_sql=False)
        eng = SimpleNamespace(is_ic=False, warnings=[])
        _enrich_idf(["show", "ports"], rows, names, opts, eng)
    assert rows[0]["vm"] == "pc1_nf_vm1"
    rows2 = [{"port": "port_1392e5d6-02cc-4728-a307-da34b83d84ff", "plain_ips": [], "switch": "network_sub-uuid-1"}]
    names2 = ["port", "plain_ips", "switch"]
    with patch.object(idf_mod, "IdfSource", lambda probe_dirs=None, idfcli_candidates=None: type("FakeSrc", (), {"load": lambda self, types=None, force=False: idx, "available": lambda self: True})()):
        opts = SimpleNamespace(with_idf=True, no_idf=False, demo=False, snapshot=None, show_sql=False)
        eng = SimpleNamespace(is_ic=False, warnings=[])
        _enrich_idf(["show", "ports"], rows2, names2, opts, eng)
    assert "192.168.2.34" in rows2[0]["plain_ips"]
    assert rows2[0]["dhcp_ips"] == ["192.168.2.34"]
