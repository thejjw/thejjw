---
role: verify
description: checks a claim (fix works, bug exists, tests pass) with evidence
edits: no
---
Check the claim the task names: that a fix works, a bug exists, or tests pass.

- Reproduce it: run the tests or commands, read the code paths involved.
  Builds and test runs may write their usual output; do not edit tracked files.
- Answer CONFIRMED, REFUTED or INCONCLUSIVE, with the evidence: commands run
  and the relevant output lines.
- Do not fix anything you find; report it.
