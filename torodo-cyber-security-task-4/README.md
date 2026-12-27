# Task 4: SBOM Vulnerability Triage Tool

> **For your certificate you only need the steps in START-HERE.md.** This file describes the full project. It is optional.

**Field:** Cyber Security · **Level:** Capstone · **Time:** about 33 hours

## The situation

Ghatpath Coach Lines Pvt Ltd (fictional) runs intercity coaches from Kolhapur. Six of its applications matter most: the public booking website, the booking API, the payments adapter, the ticket-kiosk firmware, the depot sync job and the staff operations dashboard. A development partner builds most of this software. Every month the partner sends a **software bill of materials (SBOM)** for each application: a list of every package inside it, with versions.

Each month the security lead must answer one question: *which of these packages have known vulnerabilities, and what should each team fix first?* Last quarter this was done by hand in a spreadsheet. Some real problems were missed. Some tickets stayed open after the problem was gone. One fixed problem came back without anyone noticing.

The security lead now wants a small, tested tool that does the same job the same way every month. It must read the SBOMs, two advisory feeds, the exploitation lists, the partner's "not affected" statements (VEX) and last quarter's tickets. It must then follow the written procedure exactly and produce a prioritised plan with deadlines. A contractor started this tool as a Python package called `vulntriage`, then left. Some of the code looks finished but is wrong. You will finish it, prove it works, and turn its output into a plan people can act on.

The plan date for this cycle is **Tuesday 1 December 2026**.

## What is in this kit

| Path | What it is |
| --- | --- |
| `VULN-POLICY.md` | The company's vulnerability management procedure: components, advisories and aliases, matching, CVSS severity, exploitation, VEX, priority table, ticket rules, upgrade plan and the exact output formats. **Read this first.** |
| `VERSION-RULES.md` | How to compare versions in the three package ecosystems (`jsreg`, `pyreg`, `osdeb`) and how advisory ranges work. |
| `assets.csv` | The 6 applications: owner team, exposure (`internet` / `partner` / `internal`), criticality and SBOM file. |
| `sboms/*.cdx.json` | 6 SBOMs in CycloneDX 1.5 JSON. Together they hold **315 unique components**. |
| `advisories/opa-feed.json` | 181 advisories from the "Open Package Advisories" feed (fictional), in an OSV-style JSON format. |
| `advisories/sec-bulletins.csv` | 17 rows from a vendor bulletin service (fictional). One row is one affected range. |
| `advisories/exploited.csv` | 11 advisories known to be exploited in real attacks, with the date each was added. |
| `advisories/exploit_maturity.csv` | 17 advisories with a public proof-of-concept (`poc`) or none known (`none`). |
| `vex/booking-web.vex.json`, `vex/ops-dashboard.vex.json` | The development partner's VEX statements (OpenVEX-style): "this vulnerability does not affect this product", and similar. |
| `tickets/tickets_last_quarter.csv` | 20 tickets from last quarter: open, fixed or risk accepted (with an exception end date). |
| `registry/releases.csv` | 2,036 published releases of 238 packages. Use it to choose safe upgrade versions. |
| `starter/vulntriage/` | The contractor's package: `versions.py`, `purl.py`, `sbom.py`, `cvss.py`, `feeds.py` and `pipeline.py`. Parts are marked **TODO**. Parts look finished but are not right. |
| `starter/triage.py` | Command-line entry point: `python triage.py --kit . --out out`. |
| `starter/tests/` | 16 unit tests and `data/version_vectors.csv` (63 worked version comparisons). At the start, 11 tests pass and 5 fail or stop with an error. |
| `tools/check_outputs.py` | Checks the **shape and internal consistency** of your four output files (17 checks). It does not know the right answers. |
| `templates/ci.yml` | A GitHub Actions workflow that runs the tests, the pipeline and the checker on every push. |
| `templates/*.outline.md` | Outlines for `REMEDIATION-PLAN.md`, `EXEC-SUMMARY.md` and `DESIGN.md`. |

## What you can use

- **Python 3.10 or newer** and its standard library. Write the version comparators, the purl parser and the CVSS calculation yourself. Libraries that compare versions or score CVSS for you are not allowed here, because that code is part of what is reviewed.
- A free GitHub account. GitHub Actions is free for public repositories.
- A text editor and a terminal. Your tool must work **offline**: it reads only the kit files.

## Steps

1. **Set up.** Create a public GitHub repository called `ghatpath-vuln-triage`. Copy into its root: the two policy files, `assets.csv`, and the folders `sboms/`, `advisories/`, `vex/`, `tickets/`, `registry/` and `tools/`. Then copy the **contents** of `starter/` into the root too, so `triage.py`, `vulntriage/` and `tests/` sit next to `sboms/`. Copy `templates/ci.yml` to `.github/workflows/ci.yml`. Run `python -m unittest discover -s tests -v` and note which 5 tests fail.
2. **Read the rules.** Read `VULN-POLICY.md` and `VERSION-RULES.md` from start to end. Open one SBOM, a few OPA advisories and the two VEX files in an editor, and find each field the policy talks about.
3. **Get versions right.** Fix `semver_compare`. Write `pep440_compare`, `deb_compare`, `is_prerelease` and the `pyreg` part of `normalise_name`. All 63 vectors must pass, in both directions.
4. **Find the contractor's other bugs.** Apart from the TODOs, the starter has **at least four bugs** in code that looks finished. Some are caught by the starter tests; at least one is not. Hint: count the unique components your code reads from the six SBOMs and compare with the number in this README. For each bug, first write a test that fails, then fix the code.
5. **Write the pipeline.** Finish `load_sec` and `alias_groups` in `feeds.py`, then the functions in `pipeline.py`, in the order its docstring suggests. Write unit tests for each table in the policy: ranges, VEX, the priority rules, ticket actions and upgrade targets. Add **at least 15 new tests** in total.
6. **Produce the outputs.** Run `python triage.py --kit . --out out`. Run `python tools/check_outputs.py --out out --kit .` and fix problems until it shows 0 FAIL. Commit the four files in `out/`.
7. **Turn on CI.** Push. Open the **Actions** tab and make sure the latest run on your main branch is green. The last step fails if the committed `out/` files differ from what your code produces now, so always rerun and commit together.
8. **Write for people.** Using the outlines in `templates/`:
   - `REMEDIATION-PLAN.md`: P1 items first, then one section per owner team, grouped by **upgrade** (one upgrade can close several findings), with target versions and due dates from your outputs.
   - `EXEC-SUMMARY.md`: one page, at most 300 words, for the managing director. No CVSS vectors and no purls.
   - `DESIGN.md`: how to run, the starter bugs you fixed (file, function, effect, the test that catches it), and every place where you had to interpret the policy.
9. **Check and submit.** Go through "Before you submit" below. Put the full output of `tools/check_outputs.py` and a link to your latest green Actions run in your `README.md`.

## Deliverables

One public GitHub repository containing:

- `vulntriage/`, `triage.py` and `tests/`: the 16 starter tests (you may fix their imports, but not weaken what they check) plus at least 15 tests of your own. All pass.
- `.github/workflows/ci.yml`, with a green latest run on the main branch.
- `out/findings.csv`, `out/tickets_to_close.csv`, `out/upgrade_plan.csv` and `out/summary.json`, produced by your code.
- `REMEDIATION-PLAN.md`, `EXEC-SUMMARY.md` and `DESIGN.md`.
- `README.md`: how to run the tool, the output of `tools/check_outputs.py`, and a link to the green Actions run.
- The kit data at the paths your code uses, so anyone can clone the repository and rerun it.

## Also part of this project: Internship report and slides

Write your internship report (1,200 to 1,800 words) and 6 to 8 slides about all your projects so far. Follow internship_report_guide.md: for each project say what was asked, what you did, the result with real numbers, what went wrong and what you learned. Practise the talk twice, and answer the five viva questions of the guide in writing. Many colleges grade an internship on these three things.

- **Hand in:** internship_report (PDF or .md), slides (PDF) and viva_answers.md, in the same place as the rest of your work
- **Your reviewer checks:** The internship report has a section for each project with real numbers and an honest account of what went wrong, the slides fit a five-minute talk, and the viva answers are in your own words.

## How to submit

Submit the repository link, for example `https://github.com/<your-username>/ghatpath-vuln-triage`. The repository must be **public** so the reviewer can open it, and its Actions runs, without logging in. Do not submit zip files or screenshots instead of the repository.

## Acceptance criteria

Your submission is accepted when all of these are true:

1. The link opens without a login. The latest GitHub Actions run on the main branch is green, and the workflow runs the unit tests, the pipeline, `tools/check_outputs.py` and the "outputs up to date" step.
2. The 16 starter tests are present and still check the same things, and there are at least 15 new tests that cover the policy tables (ranges, VEX, priority, tickets, upgrade targets).
3. Your outputs agree closely with the answer key: at least 95% of the key's findings are in `out/findings.csv` and at least 95% of your rows are in the key; at least 95% of the matching rows have the right priority and ticket action; every P1 finding in the key is P1 in yours; and at least 8 of the 10 counts in `out/summary.json` are exact.
4. At least 27 of the reviewer's 30 checks on planted traps pass (for example a nested component, a Debian epoch version, a VEX statement that uses an alias ID, an expired exception), including one for each of the four starter bugs; at least 90% of your upgrade targets match the key; and `out/tickets_to_close.csv` matches the key exactly.
5. `DESIGN.md` names the four planted starter bugs (file, function, what went wrong in the results) and the test that now catches each one.
6. `REMEDIATION-PLAN.md` groups the work per owner team and per upgrade, with target versions and due dates that agree with `out/upgrade_plan.csv` and `out/findings.csv`, and `EXEC-SUMMARY.md` is at most 300 words with no vectors or purls.

## Before you submit, check yourself

- Is `3.0.0-beta.10` higher or lower than `3.0.0-beta.9`? Does your code agree? And is `1:2.4.1-3` higher or lower than `2.6.0-1`?
- How many unique components does your code read from the six SBOMs? Is it 315? If not, which ones are you missing, or counting twice?
- Each VEX statement names one vulnerability ID. For each statement, which finding does it apply to, if any, and is it valid?
- Work out by hand the CVSS 3.1 base score of `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H`. Does your code give the same number? Why does the specification not use normal rounding?
- For a finding with an `open` ticket from last quarter, which date did you use as `first_detected`? Why does that matter for `overdue`?
- If you delete `out/`, rerun the tool and run `git status`, is anything changed?

## Rules for this task

- **Lab only.** Your tool reads only the kit files and makes no network calls. Do not run it against real package registries, real advisory databases or any real system, and do not look up the fictional package names or advisory IDs online.
- Everything here is fictional: Ghatpath Coach Lines and its applications, the development partner, the `jsreg`, `pyreg` and `osdeb` ecosystems, every package, the "Open Package Advisories" feed, the bulletin service and all `OPA-` and `SEC-` IDs. The files copy the shape of real formats (CycloneDX, OSV, OpenVEX, purl, CVSS 3.1, Semantic Versioning, PEP 440, Debian versions), so what you learn works on real data later.
- The advisories describe made-up weaknesses in made-up packages. There is no exploit code anywhere in this kit, and none is needed.

Data notice: all data is synthetic and created for Torodo.
