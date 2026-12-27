# Task 4: SBOM Vulnerability Triage Tool

This repository contains a completed offline vulnerability-triage project based on the supplied Torodo training kit.

## Run it
From the `starter/` directory:
```bash
python -m unittest discover -s tests -v
python triage.py --kit .. --out ../out
```
For the simple two-SBOM learning exercise:
```bash
python sbom_demo.py
```
(The demo script is in the project root; run it from the root with `python sbom_demo.py`.)

## Results
- 315 unique components across six applications; two components have no version.
- 189 advisory alias groups loaded; 13 withdrawn groups skipped.
- 105 findings; 2 VEX findings accepted as not affected; 1 invalid VEX statement.
- Actionable findings: 7 P1, 30 P2, 49 P3, 17 P4; 9 overdue.
- 4 tickets identified for closure.

## Deliverables
- `out/findings.csv` — detailed findings and priorities.
- `out/upgrade_plan.csv` — lowest safe non-prerelease upgrade candidates.
- `out/tickets_to_close.csv` — tickets without actionable findings.
- `out/summary.json` — overall counts.
- `out/top_five_remediation.csv` and `out/TOP-FIVE.md` — first five in required order.
- `out/MANAGER-BRIEF.md` — non-technical management brief.
- `sbom_demo.py` — prints booking-web and booking-api SBOM components and runs six version checks.

All data is fictional and the analysis is a point-in-time result for 1 December 2026.
