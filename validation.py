import os
import sys
import tomllib

os.chdir(os.path.dirname(os.path.abspath(__file__)))

folders = ["custom", "deploy"]
good_severity = ["low", "medium", "high", "critical"]
failure = 0

for folder in folders:
    for root, dirs, files in os.walk(folder):
        for file in files:
            if not file.endswith(".toml"):
                continue
            full_path = os.path.join(root, file)

            try:
                with open(full_path, "rb") as toml:
                    alert = tomllib.load(toml)
            except tomllib.TOMLDecodeError as error:
                print("BROKEN TOML: " + full_path + " | " + str(error))
                failure = 1
                continue

            if "rule" not in alert:
                print("NO [rule] PAGE: " + full_path)
                failure = 1
                continue
            rule = alert["rule"]

            required_fields = ["author", "description", "name", "rule_id", "risk_score", "severity", "type", "query"]
            rule_type = rule.get("type")
            if rule_type == "query":
                pass
            elif rule_type == "eql":
                required_fields.append("language")
            elif rule_type == "threshold":
                required_fields.append("threshold")
            else:
                print("UNKNOWN TYPE: " + str(rule_type) + " in " + full_path)
                failure = 1
                continue

            for field in required_fields:
                if field not in rule:
                    print("MISSING: " + field + " in " + full_path)
                    failure = 1

            if "severity" in rule and rule["severity"] not in good_severity:
                print("BAD SEVERITY: " + str(rule["severity"]) + " in " + full_path + " | use low, medium, high or critical")
                failure = 1

            if "risk_score" in rule:
                score = rule["risk_score"]
                if type(score) != int or score < 0 or score > 100:
                    print("BAD RISK SCORE: " + str(score) + " in " + full_path + " | use a number from 0 to 100")
                    failure = 1

if failure == 1:
    print("Validation FAILED")
    sys.exit(1)
print("Validation passed")
