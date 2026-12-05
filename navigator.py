import os
import json
import tomllib

os.chdir(os.path.dirname(os.path.abspath(__file__)))

counts = {}
for root, dirs, files in os.walk("deploy"):
    for file in files:
        if not file.endswith(".toml"):
            continue
        with open(os.path.join(root, file), "rb") as toml:
            alert = tomllib.load(toml)

        ids_in_this_rule = []
        for threat in alert["rule"].get("threat", []):
            for tech in threat.get("technique", []):
                ids_in_this_rule.append(tech["id"])
                for sub in tech.get("subtechnique", []):
                    ids_in_this_rule.append(sub["id"])

        for technique_id in set(ids_in_this_rule):
            counts[technique_id] = counts.get(technique_id, 0) + 1

techniques = []
for technique_id in sorted(counts):
    techniques.append({"techniqueID": technique_id, "score": counts[technique_id]})

layer = {
    "name": "My detections",
    "versions": {"attack": "19", "navigator": "5.3.2", "layer": "4.5"},
    "domain": "enterprise-attack",
    "techniques": techniques,
    "gradient": {"colors": ["#ffe766", "#8ec843"], "minValue": 1, "maxValue": 4},
}

os.makedirs("metrics", exist_ok=True)
with open("metrics/navigator.json", "w") as out:
    out.write(json.dumps(layer, indent=2))

for technique_id in sorted(counts):
    print(technique_id + "  " + str(counts[technique_id]) + " rule(s)")
print("Wrote metrics/navigator.json with " + str(len(techniques)) + " techniques")
