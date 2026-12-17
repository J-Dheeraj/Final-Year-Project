# Reproducing the study tables

Use Python 3.13 from the repository root. This check reads archived JSON only.
Keep raw reports and inventories in access-controlled storage. The repository
excludes many report folders, so a fresh checkout may lack observations.

## Check a cohort

Put one experiment in a directory with one subdirectory per model and one
CVE-ID.json per case. Preserve separate attempts in separate roots. Never
combine baseline and follow-up records in the same directory. The six study
IDs are defined in scan_results.py. Other filenames do not count.

Example for an illustrative two-model study. Replace both names and the root
with the predeclared roster and path. Repeat --expect-model for each model.

```sh
python scan_results.py --experiment archive/study --expect-model A --expect-model B --require-complete --save baseline.json
python scan_results.py --experiment archive/study --expect-model A --expect-model B --require-complete --verify baseline.json
```

The first command creates a new inventory without overwriting existing files.
Keep it outside the model folders. Retain the Git revision, Python version,
dependency lock digest, original run IDs and collection dates alongside it.
The second command compares a fresh inventory with that baseline using the
same relative paths. A mismatch requires investigation. Keep corrections in a
new cohort with a note identifying the changed records, reason and reviewer.

## Interpret the output

For incomplete cohorts omit --require-complete to inspect missing cases.
A roster mismatch still stops the check. Without a roster, absent models
cannot be detected. An observed record needs a boolean confirmation flag.
A missing record is neither a measured failure nor a success. Report both
the observed and planned denominators. Preserve each patch verdict separately.
A historical verdict label alone does not prove a validated fix.

The 95% Wilson interval describes observed binary outcomes under an independent
binomial model. Six deliberately selected cases offer limited generalisability.
Shared cases across models are paired. Do not pool them as independent trials
or use overlapping intervals to decide which model is superior.

## Before publishing

- Match each case to its original run ID and check for repeated attempts.
- Confirm which validation method generated each verdict.
- Compare table counts against the inventory and record exclusions.
- Withhold the December aggregate until the 35 versus 36 discrepancy is resolved.
- Run the reporting tests with `python -m unittest discover -s tests -p test_scan_results.py`.

Verification detects changes relative to the retained baseline. It cannot
establish the authenticity of the original records or recover missing data.
