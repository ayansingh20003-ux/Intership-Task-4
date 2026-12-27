from __future__ import annotations
import csv,json
from pathlib import Path
def load_opa(path):
    doc=json.loads(Path(path).read_text(encoding="utf-8")); out=[]
    for rec in doc["advisories"]:
        for aff in rec.get("affected",[]):
            ranges=[]
            for rg in aff.get("ranges",[]):
                r={"introduced":"0","fixed":None,"last_affected":None}
                for ev in rg["events"]:r.update(ev)
                ranges.append(r)
            vec=next((x["score"] for x in rec.get("severity",[]) if x.get("type")=="CVSS_V3"),None)
            out.append({"id":rec["id"],"source":"OPA","ecosystem":aff["package"]["ecosystem"],"package":aff["package"]["name"],"aliases":list(rec.get("aliases",[])),"withdrawn":bool(rec.get("withdrawn")),"vector":vec,"ranges":ranges,"versions":list(aff.get("versions",[]))})
    return out
def load_sec(path):
    groups={}
    with Path(path).open(encoding="utf-8",newline="") as f:
        for r in csv.DictReader(f):
            x=groups.setdefault(r["bulletin_id"],{"id":r["bulletin_id"],"source":"SEC","ecosystem":r["ecosystem"],"package":r["package"],"aliases":[a for a in (r.get("aliases") or "").split(";") if a],"withdrawn":r.get("status")=="withdrawn","vector":r.get("cvss_vector") or None,"ranges":[],"versions":[]})
            x["ranges"].append({"introduced":r.get("introduced") or "0","fixed":r.get("fixed") or None,"last_affected":r.get("last_affected") or None})
    return list(groups.values())
def alias_groups(advisories):
    parent={}
    def find(x):
        parent.setdefault(x,x)
        if parent[x]!=x:parent[x]=find(parent[x])
        return parent[x]
    def union(a,b):
        x,y=find(a),find(b)
        if x!=y:parent[y]=x
    for a in advisories:
        union(a["id"],a["id"])
        for b in a.get("aliases",[]):union(a["id"],b)
    groups={}
    for x in list(parent):groups.setdefault(find(x),set()).add(x)
    result={}
    for ids in groups.values():
        opa=sorted(x for x in ids if x.startswith("OPA-"));sec=sorted(x for x in ids if x.startswith("SEC-"))
        if opa or sec:result[(opa or sec)[0]]=sorted(ids)
    return result
