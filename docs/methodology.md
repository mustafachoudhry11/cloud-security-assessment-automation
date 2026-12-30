# Assessment Methodology

## Scope
This lab evaluates explicitly supplied resource configuration fields. It does not connect to cloud providers or discover resources.

## Process
1. Load a JSON inventory of synthetic resources.
2. Validate the inventory structure and resource identifiers.
3. Evaluate each resource against documented rules.
4. Assign an illustrative severity and prioritisation score.
5. Provide remediation guidance and indicative control references.
6. Export JSON findings and a Markdown summary.

## Severity model
- **Critical (10):** potentially high-impact exposure, such as public access or internet-exposed administrative ports.
- **High (8):** important control gap, such as missing encryption or security logging.
- **Medium (5):** governance or access-control weakness requiring review.

Scores are illustrative prioritisation aids, not a calibrated quantitative risk model. Assessors must consider exploitability, data sensitivity, compensating controls and business impact.

## Limitations
A missing field is not treated as a failed control. The engine reports a rule only when the field is explicitly set to its bad value. Real assessments require authenticated inventory collection, provider-specific semantics, evidence validation and accountable review.
