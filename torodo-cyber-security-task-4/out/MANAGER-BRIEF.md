# Task 4: SBOM Vulnerability Triage Tool
## Management brief — plan date: 1 December 2026

### What we found
We reviewed the software ingredient lists (SBOMs) for all six applications and compared their installed components with two security-warning feeds. The scan covered **315 unique components** and **189 advisory groups**. It found **105 component-and-warning matches**. Two findings were marked not affected by the development partner and excluded from the action queue; one partner statement was invalid because it did not include an accepted reason.

Of the actionable findings, **7 are P1, 30 are P2, 49 are P3 and 17 are P4**. Seven P1 items are urgent. Seven actionable findings are already past their calculated deadlines. The report also identifies **4 old tickets** that should be closed because their issue is no longer actionable.

### Why this matters
A vulnerable software part can create a way for an attacker to disrupt booking, access information or interfere with payment-related services. The highest concern is a warning already associated with attacks, especially when the affected application is reachable from the public internet. A security warning does not prove that our systems have been attacked; it means the installed version matches a known weakness and needs a controlled response.

### First actions requested
1. Approve immediate remediation for the five highest-ranked items in `top_five_remediation.csv`. The first three are in the public booking website and have warnings already seen in attacks.
2. Ask each named owner team to confirm the target version, test it in staging, deploy it safely and report completion by the due date.
3. Treat the booking-web `kav-parse` item as overdue: its calculated deadline was 9 November 2026. Ask the Web team for an immediate status and mitigation if the update cannot be deployed today.
4. Ask the security lead to review all 7 overdue findings and the one invalid partner VEX statement. Do not treat an unsupported “not affected” statement as an exemption.
5. Fund a recurring SBOM/advisory review and require dependency updates to be included in normal release work.

### What management should receive
A weekly status showing open items by priority, overdue items, deployment evidence, exceptions and any item with no safe fixed release. Owners should not close a finding merely because a ticket exists: closure requires evidence that the repaired version is deployed or that an approved, time-limited exception applies.

### Scope and limitations
This is a point-in-time review using the supplied fictional training data and a plan date of 1 December 2026. It identifies version matches, not evidence of compromise. The generated CSV files contain the full findings, upgrade candidates, ticket closures and summary. The first-five table is ordered first by known exploitation and then by application exposure, as required by the exercise.
