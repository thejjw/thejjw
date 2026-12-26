# Parallel research

Assign one thread per subagent in waves within available capacity. Wait for each wave before launching the next. If capacity is exhausted or a launch fails, cover affected threads sequentially with the same budget and evidence requirements.

Give each subagent the full research brief, thread scope, search budget, and return template below. Expand unfamiliar acronyms. Require read-only research and text responses. Only the parent writes the report.

```text
## <Thread title>

### Findings
- <finding, with inline source URLs>

### Evidence
- Claim: ...
  Source: <URL> (<publication date>)
  Quote/Data: "..."

### Gaps
- <what could not be found, and any contradictions>
```
