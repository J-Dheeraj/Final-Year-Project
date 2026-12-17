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

## Verify a closed run archive

Use Python 3.13 and a stable, read-only copy of one study. Include the original
manifest.json for each run, the associated evidence files and the dependency
lock file. Include the source commit and environment description in a provenance
file before sealing. Keep the checksum inventory outside this directory.

```sh
python audit_archive.py archive/study --save study-checksums.json
python audit_archive.py archive/study --verify study-checksums.json
```

These commands read files as data. They never execute archived programs or
follow paths from manifest fields. Each manifest must have a nonempty string
run_id and a CVE identifier. Each run and CVE pair must be unique within the
archive. Separate independent studies if they reuse IDs. Preserve legacy
records with missing IDs unchanged and document their limitations separately.

The inventory covers the bytes and relative names of regular files under the
chosen directory. It excludes file metadata and empty directories. Linked
entries are rejected. Review the initial file list against collection records
before trusting the baseline. A successful comparison cannot detect evidence
that was already absent at baseline, prove the reported verdict or authenticate
the person who created the archive. Store the baseline separately under access
control. Never update it just to clear a failed comparison.

When a check fails, preserve both copies and classify each difference. Record
the reviewer, time, original and replacement digests, reason and impact on
reported counts. Keep any corrected release separate from the original.

## September publication checks

[Summary](evidence/september.md) · [Historical index](evidence/september.csv) · [LaTeX table](evidence/september.tex)

Run `python study_tables.py --check` at the repository root. Use `python study_tables.py` to regenerate all three derived files after a reviewed change. The registry in study_tables.py fixes the September roster. The flat catalogue and incomplete December batch are excluded. The source snapshot for the initial index is 8be6def57e3a0a40c4a7894f34f1805d7b5ed789. Retain original line endings for byte verification.

The descriptive index preserves null outcomes and historical labels. One positive validation flag accompanies an inconclusive crash. The specific verdict takes precedence and the review flag stays set. Strict mode rejects unresolved disagreements. Version 2 inventories add identity and validation fields. Preserve version 1 baselines separately.

Archive references must be relative to their manifest folder using forward slashes. Absolute and parent paths are rejected. Legacy archives need a separately documented portable copy. Presence checks cover declared references only. Undeclared evidence cannot be inferred.
