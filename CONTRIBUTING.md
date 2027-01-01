# Contributing

Anyone can open an issue, fork the repository and submit a pull request from their fork. The project owner controls merges into the main repository.

Describe the change, its security impact and how you verified it. Security policies, agent permissions, CI and release changes require careful review. Never include real credentials or customer data.

Run the local lab with Python 3.11 or later.

```bash
PYTHONPATH=src python -m information_security_sdk lab lab/cases.json
PYTHONPATH=src python -m unittest discover -s tests
```

Lab fixtures are static-analysis inputs and should not be executed. Report vulnerabilities through the private channel described in [SECURITY.md](SECURITY.md).
