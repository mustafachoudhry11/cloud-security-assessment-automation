# Cloud Security Assessment & Automation

A synthetic, lab-safe cloud security posture assessment portfolio. This project evaluates cloud configuration evidence, identifies security control gaps, prioritises risk and produces actionable reports without connecting to a live Azure or AWS account.

## Capabilities
- Review synthetic cloud resource configuration records.
- Detect common posture gaps using transparent rules.
- Assign severity and risk scores.
- Map findings to indicative CIS guidance and ISO/IEC 27001 references.
- Generate JSON findings and Markdown reports.
- Run automated tests with GitHub Actions.

## Quick start
Uses Python's standard library; no cloud credentials or SDKs are required.

```bash
python src/assess.py --input samples/cloud-inventory.json --json-output output/findings.json --markdown-output output/report.md
```

## Checks included
| Check | Example risk |
|---|---|
| Public storage exposure | Unintended data disclosure |
| Encryption at rest disabled | Confidentiality gap |
| Logging disabled | Reduced detection capability |
| Exposed administrative port | Increased attack surface |
| Least-privilege gap | Excessive permissions |

## Project structure
```text
src/                 Assessment engine and reporting
tests/               Automated unit tests
samples/             Synthetic cloud inventory
docs/                Methodology and control mapping
.github/workflows/   Continuous integration
```

## Safety and scope
- All input data is synthetic and uses fictional resource identifiers.
- No Azure or AWS APIs are called.
- No credentials, secrets or production configuration are required.
- Findings are indicators for review, not proof of exploitability or compliance failure.
- Validate control applicability and benchmark versions before operational use.

See [control mapping](docs/control-mapping.md) and [assessment methodology](docs/methodology.md).

## Disclaimer
Educational portfolio project only. It is not a cloud scanner, penetration-testing tool or compliance certification engine.
