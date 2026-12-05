import os
import csv
import tomllib

os.chdir(os.path.dirname(os.path.abspath(__file__)))

rows = []
for root, dirs, files in os.walk("deploy"):
    for file in sorted(files):
        if not file.endswith(".toml"):
            continue
        with open(os.path.join(root, file), "rb") as toml:
            alert = tomllib.load(toml)
        rule = alert["rule"]

        tactics = []
        techniques = []
        for threat in rule.get("threat", []):
            tactics.append(threat.get("tactic", {}).get("name", "none"))
            for tech in threat.get("technique", []):
                techniques.append(tech["id"] + " - " + tech["name"])
                for sub in tech.get("subtechnique", []):
                    techniques.append(sub["id"] + " - " + sub["name"])

        rows.append([
            rule["name"],
            alert.get("metadata", {}).get("creation_date", ""),
            "; ".join(rule.get("author", [])),
            rule["risk_score"],
            rule["severity"],
            "; ".join(tactics),
            "; ".join(techniques),
        ])

os.makedirs("metrics", exist_ok=True)
with open("metrics/detections.csv", "w", newline="") as out:
    writer = csv.writer(out)
    writer.writerow(["name", "date", "author", "risk_score", "severity", "tactic", "techniques"])
    writer.writerows(rows)

print("Wrote metrics/detections.csv with " + str(len(rows)) + " rules")
