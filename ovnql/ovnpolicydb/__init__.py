"""ovnpolicydb – isolated OVN Policy DB (CT_Mapping).

Public:
  load_ct_mapping, get_ct_for_rule, ct_label_summary

This package never imports ovnshim or idf.
"""
from __future__ import annotations

from .ctmapping import ct_label_summary, get_ct_for_rule, load_ct_mapping  # noqa: F401

__all__ = ["load_ct_mapping", "get_ct_for_rule", "ct_label_summary"]
