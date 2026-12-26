"""idf – isolated IDF source package.

Public:
  IdfSource, flatten_idf_entity, vm_name_for_port, vpc_info, subnet_info, ...

This package never imports ovnshim or ovnpolicydb.
"""
from __future__ import annotations

from .source import (  # noqa: F401
    ENTITY_TYPES,
    IdfSource,
    IDFCLI_CANDIDATES,
    flatten_idf_entity,
    vm_name_for_port,
    dhcp_ips_for_port,
    vm_categories_for_uuid,
    subnet_info,
    vpc_info,
    hostname_for_port,
    port_sets_for_port,
    vpc_info_for_port,
    node_for_chassis,
    host_details_for_chassis,
    load_idf,
)

__all__ = ["IdfSource", "ENTITY_TYPES", "IDFCLI_CANDIDATES", "load_idf"]
