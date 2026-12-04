import os
import sys
import tomllib
import requests

os.chdir(os.path.dirname(os.path.abspath(__file__)))

folders = ["custom", "deploy"]
url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

response = requests.get(url, timeout=120)
mitre_data = response.json()

mitremapped = {}
for obj in mitre_data["objects"]:
    if obj["type"] != "attack-pattern":
        continue
    for ref in obj["external_references"]:
        if "external_id" in ref and ref["external_id"].startswith("T"):
            tactics = []
            for tactic in obj.get("kill_chain_phases", []):
                tactics.append(tactic["phase_name"])
            technique = ref["external_id"]
            mitremapped[technique] = {
                "tactics": tactics,
                "name": obj["name"],
                "deprecated": obj.get("x_mitre_deprecated", False),
                "revoked": obj.get("revoked", False),
            }

failure = 0
alert_data = {}
for folder in folders:
    for root, dirs, files in os.walk(folder):
        for file in files:
            if not file.endswith(".toml"):
                continue
            with open(os.path.join(root, file), "rb") as toml:
                alert = tomllib.load(toml)
            rows = []
            for threat in alert.get("rule", {}).get("threat", []):
                if threat.get("framework") != "MITRE ATT&CK":
                    continue
                tactic = threat.get("tactic", {}).get("name", "N/A")
                techniques = threat.get("technique", [])
                if type(techniques) != list:
                    print("ONE BRACKET: write [[rule.threat.technique]] with two brackets in " + file)
                    failure = 1
                    continue
                for tech in techniques:
                    rows.append({
                        "tactic": tactic,
                        "technique_id": tech["id"],
                        "technique_name": tech["name"],
                        "subtechniques": tech.get("subtechnique", []),
                    })
            alert_data[file] = rows

for file in alert_data:
    for line in alert_data[file]:
        tactic = line["tactic"].lower().replace(" ", "-")
        technique_id = line["technique_id"]

        if technique_id not in mitremapped:
            print("FAKE ID: " + technique_id + " in " + file)
            failure = 1
            continue

        if tactic not in mitremapped[technique_id]["tactics"]:
            print("WRONG TACTIC: " + technique_id + " under " + tactic + " in " + file + " | MITRE says " + str(mitremapped[technique_id]["tactics"]))
            failure = 1

        mitre_name = mitremapped[technique_id]["name"]
        if line["technique_name"] != mitre_name:
            print("WRONG NAME: " + technique_id + " rule says " + line["technique_name"] + ", MITRE says " + mitre_name + " in " + file)
            failure = 1

        if mitremapped[technique_id]["deprecated"] or mitremapped[technique_id]["revoked"]:
            print("RETIRED: " + technique_id + " in " + file)
            failure = 1

        for sub in line["subtechniques"]:
            sub_id = sub["id"]
            if sub_id not in mitremapped:
                print("FAKE SUB ID: " + sub_id + " in " + file)
                failure = 1
                continue
            if not sub_id.startswith(technique_id + "."):
                print("WRONG PARENT: " + sub_id + " is not under " + technique_id + " in " + file)
                failure = 1
            if sub["name"] != mitremapped[sub_id]["name"]:
                print("WRONG SUB NAME: " + sub_id + " rule says " + sub["name"] + ", MITRE says " + mitremapped[sub_id]["name"] + " in " + file)
                failure = 1
            if mitremapped[sub_id]["deprecated"] or mitremapped[sub_id]["revoked"]:
                print("RETIRED SUB: " + sub_id + " in " + file)
                failure = 1

if failure == 1:
    print("MITRE check FAILED")
    sys.exit(1)
print("MITRE check passed")
