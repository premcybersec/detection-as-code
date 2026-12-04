# Detection as code (Prem's lab)

My detection rules for Elastic, written as TOML files and checked by Python.

| Folder / file | What it is |
|---|---|
| `custom/` | Rules I study and check. They are NOT sent to Elastic. |
| `deploy/` | Rules that are ready. `deploy.py` sends these to Elastic. |
| `validation.py` | Checks every rule has the fields Elastic needs. |
| `mitre.py` | Checks the MITRE ATT&CK IDs, names and tactics against MITRE's live data. |
| `deploy.py` | Sends the rules in `deploy/` to Elastic (create, or update if it exists). |

Run them in this order, from this folder:

```
python validation.py
python mitre.py
python deploy.py
```

`deploy.py` asks for the Elastic API key. The key is never saved in a file.

Branches: work on `dev`, then open a pull request into `main`.
