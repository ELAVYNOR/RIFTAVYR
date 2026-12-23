"""Deterministic finding comparison between two canonical RIFTAVYR report payloads."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def _key(item: dict[str,Any]) -> str:
    meta=item.get("metadata") if isinstance(item.get("metadata"),dict) else {}
    explicit=meta.get("dedup_key")
    if explicit: return str(explicit)  # noqa: E701
    stable={"category":item.get("category"),"asset_id":item.get("asset_id"),"endpoint_id":item.get("endpoint_id"),"title":item.get("title")}
    if any(value not in (None, "") for value in stable.values()):
        return hashlib.sha256(json.dumps(stable,sort_keys=True,default=str).encode()).hexdigest()
    return str(item.get("finding_id") or hashlib.sha256(json.dumps(item,sort_keys=True,default=str).encode()).hexdigest())

def _findings(report: dict[str,Any]) -> dict[str,dict[str,Any]]:
    out={}
    for group in ("confirmed_findings","potential_findings","needs_human_review","review_queue","suppressed_false_positives"):
        for item in report.get(group) or []:
            if isinstance(item,dict): out.setdefault(_key(item),item)  # noqa: E701
    return out

class RunComparison:
    def compare(self, current: dict[str,Any], baseline: dict[str,Any]) -> dict[str,Any]:
        a,b=_findings(current),_findings(baseline)
        added=sorted(set(a)-set(b)); resolved=sorted(set(b)-set(a)); common=set(a)&set(b)  # noqa: E702
        changed=[]
        for key in sorted(common):
            old,new=b[key],a[key]
            fields=("severity","verdict","confidence","title")
            delta={f:{"before":old.get(f),"after":new.get(f)} for f in fields if old.get(f)!=new.get(f)}
            if delta: changed.append({"key":key,"finding_id":new.get("finding_id"),"changes":delta})  # noqa: E701
        return {"current_scan_id":current.get("scan_id"),"baseline_scan_id":baseline.get("scan_id"),
                "added_count":len(added),"resolved_count":len(resolved),"changed_count":len(changed),
                "added":[{"key":k,"finding":a[k]} for k in added],
                "resolved":[{"key":k,"finding":b[k]} for k in resolved],"changed":changed}
