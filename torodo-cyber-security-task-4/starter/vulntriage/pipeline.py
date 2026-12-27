"""The triage pipeline: VULN-POLICY.md sections 4 to 11.

Suggested order of work (each step can be unit-tested on its own):
    1. is_affected            - ranges and explicit versions (VERSION-RULES.md section 5)
    2. exploitation           - exploited.csv / exploit_maturity.csv, any ID of the group, date rule
    3. vex_decision           - which statement applies, valid or invalid
    4. priority               - the 8-row table plus the mission-critical raise
    5. ticket_decision        - NEW / EXISTING / REOPEN / EXCEPTION_* and the dates
    6. upgrade_target         - lowest safe, non-pre-release version above the installed one
    7. run                    - glue everything together and write the four files in out/
"""
from __future__ import annotations

from datetime import date, timedelta
import csv, json, re
from .feeds import load_opa, load_sec, alias_groups
from .purl import parse_purl, package_name
from .sbom import load_components
from .versions import compare, is_prerelease, normalise_name
from .cvss import base_score, severity_band
from pathlib import Path

PLAN_DATE = date(2026, 12, 1)
SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}

FINDINGS_COLUMNS = ["app", "component", "ecosystem", "installed_version", "advisory_id", "aliases", "cvss_score",
                    "severity_band", "exploitation", "exposure", "criticality", "vex_status", "priority", "ticket_id",
                    "ticket_action", "first_detected", "due_date", "overdue"]
CLOSE_COLUMNS = ["ticket_id", "app", "component", "advisory_id", "reason"]
UPGRADE_COLUMNS = ["app", "component", "ecosystem", "installed_version", "target_version", "advisories_fixed",
                   "highest_priority", "major_upgrade"]



def is_affected(advisory, ecosystem, package, version):
    if advisory["ecosystem"] != ecosystem or normalise_name(ecosystem,advisory["package"]) != package: return False
    if version in advisory.get("versions",[]): return True
    for r in advisory.get("ranges",[]):
        lo=r.get("introduced") or "0"; hi=r.get("fixed"); last=r.get("last_affected")
        if compare(ecosystem,version,lo)>=0 and (hi is None or compare(ecosystem,version,hi)<0) and (last is None or compare(ecosystem,version,last)<=0): return True
    return False

def exploitation(group_ids, exploited_rows, maturity_rows, plan_date=PLAN_DATE):
    ids=set(group_ids)
    if any(r["advisory_id"] in ids and date.fromisoformat(r["date_added"])<=plan_date for r in exploited_rows): return "active"
    if any(r["advisory_id"] in ids and r["maturity"]=="poc" for r in maturity_rows): return "poc"
    return "none"

def vex_decision(app, ecosystem, package, version, group_ids, statements):
    allowed={"component_not_present","vulnerable_code_not_present","vulnerable_code_not_in_execute_path","vulnerable_code_cannot_be_controlled_by_adversary","inline_mitigations_already_exist"}
    for st in statements:
        if st.get("vulnerability",{}).get("name") not in group_ids: continue
        for prod in st.get("products",[]):
            if prod.get("@id") != f"app:{app}": continue
            for sub in prod.get("subcomponents",[]):
                try: p=parse_purl(sub["@id"])
                except Exception: continue
                if p["version"] and p["ecosystem"]==ecosystem and package_name(p)==package and compare(ecosystem,p["version"],version)==0:
                    status=st.get("status")
                    if status=="not_affected": return "not_affected" if st.get("justification") in allowed else "invalid"
                    if status in ("affected","under_investigation"): return status
    return "none"

def priority(exploitation_level, exposure, band, criticality):
    if exploitation_level=="active" and exposure in ("internet","partner"): p=1
    elif exploitation_level=="active" and band=="critical": p=1
    elif exploitation_level=="active": p=2
    elif exploitation_level=="poc" and exposure=="internet" and band in ("critical","high"): p=2
    elif band=="critical" and exposure in ("internet","partner"): p=2
    elif band in ("critical","high"): p=3
    elif exploitation_level=="poc": p=3
    else: p=4
    return p-1 if criticality=="mission-critical" and p>=3 else p

def ticket_decision(ticket, plan_date=PLAN_DATE):
    if not ticket: return "NEW",plan_date
    if ticket["status"]=="open": return "EXISTING",date.fromisoformat(ticket["opened_on"])
    if ticket["status"]=="fixed": return "REOPEN",plan_date
    if ticket["status"]=="risk_accepted":
        return ("EXCEPTION_ACTIVE",date.fromisoformat(ticket["opened_on"])) if date.fromisoformat(ticket["exception_until"])>=plan_date else ("EXCEPTION_EXPIRED",plan_date)
    return "NEW",plan_date

def upgrade_target(ecosystem, package, installed, releases, advisories_for_package):
    candidates=[]
    for r in releases:
        if r["ecosystem"]!=ecosystem or normalise_name(ecosystem,r["package"])!=package: continue
        v=r["version"]
        if compare(ecosystem,v,installed)<=0 or is_prerelease(ecosystem,v): continue
        if any(not a["withdrawn"] and is_affected(a,ecosystem,package,v) for a in advisories_for_package): continue
        candidates.append(v)
    from functools import cmp_to_key
    return min(candidates,key=cmp_to_key(lambda a,b:compare(ecosystem,a,b))) if candidates else None

def _read_csv(path):
    with Path(path).open(encoding="utf-8",newline="") as f:return list(csv.DictReader(f))
def _write_csv(path, columns, rows):
    with Path(path).open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=columns); w.writeheader(); w.writerows(rows)

def run(kit: Path, out: Path) -> dict:
    kit=Path(kit); out=Path(out); out.mkdir(parents=True,exist_ok=True)
    assets=_read_csv(kit/"assets.csv"); components=[]; unversioned=[]
    for asset in assets:
        app,raw=load_components(kit/asset["sbom_file"]); seen=set()
        for c in raw:
            try: p=parse_purl(c["purl"]) if c.get("purl") else None
            except Exception: p=None
            eco=p["ecosystem"] if p else ""; pkg=package_name(p) if p else normalise_name("",c.get("name") or "unknown")
            ver=p["version"] if p and p["version"] else c.get("version")
            key=(eco,pkg,ver)
            if key in seen: continue
            seen.add(key)
            if not ver: unversioned.append(f"{app}:{pkg}")
            components.append({"app":app,"ecosystem":eco,"package":pkg,"version":ver,"display_version":c.get("version") or (p["version"] if p else "")})
    advisories=load_opa(kit/"advisories/opa-feed.json")+load_sec(kit/"advisories/sec-bulletins.csv")
    groups=alias_groups(advisories); records={a["id"]:a for a in advisories}; group_records={}; withdrawn=0
    for primary,ids in groups.items():
        rec=records.get(primary)
        if rec:
            group_records[primary]=(ids,rec)
            if rec["withdrawn"]: withdrawn+=1
    exploited=_read_csv(kit/"advisories/exploited.csv"); maturity=_read_csv(kit/"advisories/exploit_maturity.csv")
    releases=_read_csv(kit/"registry/releases.csv"); tickets=_read_csv(kit/"tickets/tickets_last_quarter.csv")
    vex_by_app={}
    for asset in assets:
        vp=kit/"vex"/f'{asset["app"]}.vex.json'
        vex_by_app[asset["app"]]=json.loads(vp.read_text())["statements"] if vp.exists() else []
    rows=[]; actionable=[]; invalid=notaffected=0
    for c in components:
        if not c["version"] or not c["ecosystem"]: continue
        for primary,(ids,rec) in group_records.items():
            if rec["withdrawn"] or not is_affected(rec,c["ecosystem"],c["package"],c["version"]): continue
            asset=next(a for a in assets if a["app"]==c["app"])
            exp=exploitation(ids,exploited,maturity); score=base_score(rec["vector"]) if rec.get("vector") else None; band=severity_band(score)
            vex=vex_decision(c["app"],c["ecosystem"],c["package"],c["version"],set(ids),vex_by_app[c["app"]])
            if vex=="invalid": invalid+=1
            na=vex=="not_affected"
            if na: notaffected+=1
            pr=priority(exp,asset["exposure"],band,asset["criticality"]) if not na else None
            t=next((x for x in tickets if x["app"]==c["app"] and normalise_name("",x["component"])==c["package"] and x["advisory_id"] in ids),None)
            action,first=ticket_decision(t) if not na else ("NOT_AFFECTED",None)
            due=first+timedelta(days=SLA_DAYS[pr]) if first and pr and action!="EXCEPTION_ACTIVE" else None
            row={"app":c["app"],"component":c["package"],"ecosystem":c["ecosystem"],"installed_version":c["display_version"],"advisory_id":primary,"aliases":";".join(sorted(set(ids)-{primary})),"cvss_score":f"{score:.1f}" if score is not None else "","severity_band":band,"exploitation":exp,"exposure":asset["exposure"],"criticality":asset["criticality"],"vex_status":vex,"priority":f"P{pr}" if pr else "-","ticket_id":t["ticket_id"] if t else "","ticket_action":action,"first_detected":first.isoformat() if first and not na else "","due_date":due.isoformat() if due else "","overdue":"yes" if due and due<PLAN_DATE else "no"}
            rows.append(row)
            if not na: actionable.append(row)
    rows.sort(key=lambda r:(r["app"],r["component"],r["installed_version"],r["advisory_id"]))
    _write_csv(out/"findings.csv",FINDINGS_COLUMNS,rows)
    close=[]
    for t in tickets:
        if t["status"] not in ("open","risk_accepted"): continue
        comp=normalise_name("",t["component"])
        matched=next((r for r in rows if r["app"]==t["app"] and r["component"]==comp and (t["advisory_id"]==r["advisory_id"] or t["advisory_id"] in r["aliases"].split(";"))),None)
        if matched and matched["ticket_action"]!="NOT_AFFECTED": continue
        withdrawn_ticket=any(rec["withdrawn"] and t["advisory_id"] in ids for ids,rec in group_records.values())
        reason="advisory_withdrawn" if withdrawn_ticket else "vex_not_affected" if matched else "no_longer_present"
        close.append({"ticket_id":t["ticket_id"],"app":t["app"],"component":t["component"],"advisory_id":t["advisory_id"],"reason":reason})
    _write_csv(out/"tickets_to_close.csv",CLOSE_COLUMNS,close)
    grouped={}
    for r in actionable: grouped.setdefault((r["app"],r["component"],r["ecosystem"],r["installed_version"]),[]).append(r)
    upgrade=[]
    for (app,pkg,eco,inst),fs in grouped.items():
        target=upgrade_target(eco,pkg,inst,releases,[a for a in advisories if normalise_name(eco,a["package"])==pkg])
        hp=min(int(x["priority"][1:]) for x in fs); major=""
        if target:
            def maj(v):
                if eco=="osdeb": return (int(v.split(":",1)[0]) if ":" in v else 0,v.split(":",1)[-1].split(".",1)[0])
                return v.split("!",1)[-1].split(".")[0]
            major="yes" if maj(inst)!=maj(target) else "no"
        upgrade.append({"app":app,"component":pkg,"ecosystem":eco,"installed_version":inst,"target_version":target or "none","advisories_fixed":len(fs) if target else 0,"highest_priority":f"P{hp}","major_upgrade":major})
    upgrade.sort(key=lambda r:(r["app"],r["component"])); _write_csv(out/"upgrade_plan.csv",UPGRADE_COLUMNS,upgrade)
    byp={f"P{i}":sum(r["priority"]==f"P{i}" for r in actionable) for i in range(1,5)}
    byapp={a["app"]:sum(r["app"]==a["app"] for r in actionable) for a in assets}
    summary={"plan_date":PLAN_DATE.isoformat(),"apps":len(assets),"components_total":len(components),"unversioned_components":sorted(unversioned),"advisories_loaded":len(groups),"withdrawn_skipped":withdrawn,"findings_total":len(rows),"by_priority":byp,"not_affected_by_vex":notaffected,"invalid_vex_statements":invalid,"overdue":sum(r["overdue"]=="yes" for r in actionable),"tickets_to_close":len(close),"by_app":byapp}
    (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    return summary
