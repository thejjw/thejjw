---
name: session-exporter
description: Exports the current session conversation history to a Markdown file with a timestamp in the filename. Use when the user types /export or requests a chat export.
---

# Session Exporter

This skill enables exporting the current conversation history into a structured Markdown file for archival or sharing.

## Workflow

1.  **Generate Descriptive Prefix**:
    *   Analyze the conversation to create a very short, descriptive slug (~20 characters, lowercase, hyphens instead of spaces).
    *   Example: `create-export-skill` or `fix-parser-bug`.
    *   If a descriptive slug cannot be determined, fall back to `session`.
2.  **Generate Timestamp**: Generate a timestamp in `YYYYMMDD_HHMMSS` format.
3.  **Gather History**: Collect the available user-visible user and assistant messages in chronological order. Exclude internal instructions, private reasoning, and tool traces. Never reconstruct missing turns from summaries. If no transcript is accessible, explain the limitation and request the transcript without creating an empty export.
4.  **Format Content**:
    *   Start with a title: `# Session Export - [Slug] - [Timestamp]`
    *   Include a "Session Info" section with the export date. Mark the export as partial and identify any known gaps when history is truncated or completeness cannot be verified.
    *   Use only recorded message timestamps. Write `Unavailable` for missing times. Calculate response duration only from a reliably paired user message and assistant response with comparable timestamps in chronological order. Otherwise write `Unavailable`. Never substitute the export time.
    *   For each turn:
        *   `## User`
        *   `Timestamp: [User message timestamp]`
        *   [User's message content]
        *   `## Assistant`
        *   `Timestamp: [Assistant message timestamp]`
        *   `Response duration: [Elapsed time since the preceding user message]`
        *   [Assistant's message content]
5.  **Save File**: Write the formatted content to a file named `[slug]_[timestamp].md` in the workspace root.
6.  **Confirm**: Inform the user where the file was saved and disclose partial history or missing timing data.

## Example Request

User: "/export the session"
Assistant: [Triggers skill, generates 'create-export-skill_20260502_221000.md', and saves file]
