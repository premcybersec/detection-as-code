import os
import datetime
import tomllib

os.chdir(os.path.dirname(os.path.abspath(__file__)))

today = datetime.date.today()
year = today.year
month = today.month

months = []
for title in ["This month", "Last month", "Two months ago"]:
    month_text = datetime.date(year, month, 1).strftime("%Y-%m")
    months.append([title, month_text])
    month = month - 1
    if month == 0:
        month = 12
        year = year - 1

bags = {}
for title, month_text in months:
    bags[month_text] = []

for root, dirs, files in os.walk("deploy"):
    for file in sorted(files):
        if not file.endswith(".toml"):
            continue
        with open(os.path.join(root, file), "rb") as toml:
            alert = tomllib.load(toml)
        rule = alert["rule"]

        date = alert.get("metadata", {}).get("creation_date", "")
        parts = date.split("/")
        if len(parts) < 2:
            print("NO DATE: " + file)
            continue
        rule_month = parts[0] + "-" + parts[1]

        if rule_month not in bags:
            continue

        techniques = []
        for threat in rule.get("threat", []):
            for tech in threat.get("technique", []):
                techniques.append(tech["id"])
                for sub in tech.get("subtechnique", []):
                    techniques.append(sub["id"])

        name = rule["name"].replace("|", "-")
        author = ", ".join(rule.get("author", []))
        row = "| " + name + " | " + date + " | " + author + " | " + str(rule["risk_score"]) + " | " + rule["severity"] + " | " + ", ".join(techniques) + " |"
        bags[rule_month].append(row)

lines = ["# Detection Report", "", "Made on " + str(today), ""]
for title, month_text in months:
    lines.append("## " + title + " (" + month_text + "): " + str(len(bags[month_text])) + " new rule(s)")
    lines.append("")
    lines.append("| Rule | Date | Author | Risk | Severity | ATT&CK |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for row in bags[month_text]:
        lines.append(row)
    lines.append("")

os.makedirs("metrics", exist_ok=True)
with open("metrics/report.md", "w") as out:
    out.write("\n".join(lines))

for title, month_text in months:
    print(title + " (" + month_text + "): " + str(len(bags[month_text])) + " rule(s)")
print("Wrote metrics/report.md")
