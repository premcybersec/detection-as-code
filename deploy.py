import os
import sys
import json
import getpass
import tomllib
import requests

os.chdir(os.path.dirname(os.path.abspath(__file__)))

kibana = os.environ.get("ELASTIC_URL", "https://my-security-project-d58a18.kb.us-east4.gcp.elastic.cloud")
key = os.environ.get("ELASTIC_KEY")
if not key:
    key = getpass.getpass("Paste key (hidden): ")
if len(key) == 0:
    print("FAILED: no key")
    sys.exit(1)

url = kibana.rstrip("/") + "/api/detection_engine/rules"
headers = {"Authorization": "ApiKey " + key,
           "kbn-xsrf": "true",
           "Content-Type": "application/json"}

failure = 0
for root, dirs, files in os.walk("deploy"):
    for file in files:
        if not file.endswith(".toml"):
            continue
        with open(os.path.join(root, file), "rb") as toml:
            text = tomllib.load(toml)
        if "rule" not in text:
            print("SKIPPED (no [rule] page): " + file)
            failure = 1
            continue
        x = json.dumps(text["rule"])

        answer = requests.post(url, headers=headers, data=x, timeout=60)
        if answer.status_code == 200:
            print("CREATED: " + file)
        elif answer.status_code == 409:
            answer = requests.put(url, headers=headers, data=x, timeout=60)
            if answer.status_code == 200:
                print("UPDATED: " + file)
            else:
                print("FAILED update: " + file + " | " + str(answer.status_code) + " " + answer.text)
                failure = 1
        else:
            print("FAILED: " + file + " | " + str(answer.status_code) + " " + answer.text)
            failure = 1

if failure == 1:
    print("Deploy FAILED")
    sys.exit(1)
print("Deploy finished")
