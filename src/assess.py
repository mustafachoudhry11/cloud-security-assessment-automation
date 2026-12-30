"""Rule-based cloud posture assessment over synthetic JSON inventory."""
import argparse, json
from pathlib import Path

RULES = [
("CLOUD-001","public_access",True,"Public access enabled","Critical",10,"Restrict public access and confirm business need.",["CIS cloud storage guidance","ISO27001:A.5.15","ISO27001:A.8.3"]),
("CLOUD-002","encryption_at_rest",False,"Encryption at rest disabled","High",8,"Enable approved encryption and verify key management.",["CIS data protection guidance","ISO27001:A.8.24"]),
("CLOUD-003","logging_enabled",False,"Security logging disabled","High",8,"Enable audit and diagnostic logs and define retention.",["CIS logging guidance","ISO27001:A.8.15","ISO27001:A.8.16"]),
("CLOUD-004","admin_port_exposed",True,"Administrative port exposed","Critical",10,"Remove broad internet exposure; restrict management access.",["CIS network guidance","ISO27001:A.8.20","ISO27001:A.8.21"]),
("CLOUD-005","least_privilege",False,"Least-privilege review required","Medium",5,"Review permissions and remove unnecessary privileges.",["CIS IAM guidance","ISO27001:A.5.15","ISO27001:A.8.2"]),
]

def assess_inventory(inventory):
    resources=inventory.get("resources")
    if not isinstance(resources,list): raise ValueError("Inventory must contain a resources array")
    findings=[]
    for resource in resources:
        if not isinstance(resource,dict) or not resource.get("resource_id"):
            raise ValueError("Each resource must have resource_id")
        for rid,field,bad,title,severity,score,recommendation,controls in RULES:
            if resource.get(field) is bad:
                findings.append({"finding_id":f"{rid}-{resource['resource_id']}","rule_id":rid,
                    "resource_id":resource["resource_id"],"provider":resource.get("provider","Unknown"),
                    "resource_type":resource.get("resource_type","Unknown"),"title":title,
                    "severity":severity,"risk_score":score,"recommendation":recommendation,
                    "control_references":controls})
    return sorted(findings,key=lambda x:(-x["risk_score"],x["resource_id"],x["rule_id"]))

def markdown_report(findings):
    lines=["# Cloud Security Assessment Report","",f"**Findings:** {len(findings)}","","| Severity | Count |","|---|---:|"]
    for severity in ("Critical","High","Medium","Low"):
        lines.append(f"| {severity} | {sum(f['severity']==severity for f in findings)} |")
    lines += ["","## Findings",""]
    if not findings: lines.append("No findings were identified by the configured rules.")
    for f in findings:
        lines += [f"### {f['finding_id']}","",f"- **Severity:** {f['severity']} (score {f['risk_score']}/10)",
          f"- **Resource:** {f['resource_id']} ({f['provider']} / {f['resource_type']})",
          f"- **Finding:** {f['title']}",f"- **Recommendation:** {f['recommendation']}",
          f"- **Control references:** {', '.join(f['control_references'])}",""]
    lines += ["## Limitations","","This report uses supplied synthetic fields and simple rules. It is not proof of exploitability, a complete assessment or a compliance certification."]
    return "\n".join(lines)+"\n"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",default="samples/cloud-inventory.json")
    p.add_argument("--json-output",default="output/findings.json")
    p.add_argument("--markdown-output",default="output/report.md")
    a=p.parse_args()
    inventory=json.loads(Path(a.input).read_text(encoding="utf-8"))
    findings=assess_inventory(inventory)
    for path,data in ((Path(a.json_output),json.dumps(findings,indent=2)+"\n"),(Path(a.markdown_output),markdown_report(findings))):
        path.parent.mkdir(parents=True,exist_ok=True); path.write_text(data,encoding="utf-8")
    print(f"Assessment complete: {len(findings)} finding(s).")
if __name__=="__main__": main()
