# Sources and Maintenance

**Original resource.** This skill is derived from the Google Rust Style Guide:
<https://google.github.io/styleguide/rustguide.html>
(upstream source: `google/styleguide`, file `rustguide.md`).

The guide's stated goals, which explain why a rule exists when the rule alone
looks arbitrary:

- Prioritize readability and maintainability over writeability.
- Favor better automation -- consistency makes Large-Scale Changes possible.
- Stay consistent with the wider Rust ecosystem where possible.
- Every rule must pull its weight.
- Rules should settle minor disagreements instead of reopening them.

The guide also defers to the official Rust style guide and the Rust API
guidelines wherever they do not conflict, and splits API-design rules into
binding rules for library code and recommendations for application code.

**Related Rust guides to check when extending or correcting this skill:**

- Official Rust Style Guide -- <https://doc.rust-lang.org/nightly/style-guide/>
- Rust Style Guide editions (style changes per Rust version) --
  <https://doc.rust-lang.org/style-guide/editions.html>
- Rust API Guidelines -- <https://rust-lang.github.io/api-guidelines/>
- Clippy lint index -- <https://rust-lang.github.io/rust-clippy/master/index.html>
- rustfmt configuration -- <https://rust-lang.github.io/rustfmt/>
- Comprehensive Rust (naming conventions, API design) --
  <https://google.github.io/comprehensive-rust/>

**Sibling skills.**

- `spf13/go-skills` -> `go` -- the structural template for this file (shape,
  activation triggers, anti-pattern sections, toolchain guidance).
  <https://github.com/spf13/go-skills>
- `apollographql/skills` -> `rust-best-practices` -- installed separately by
  `Install-AiSkills`. It covers the Apollo Rust Best Practices handbook
  (idioms, clippy, error handling, testing, type state) with per-chapter
  reference files; this skill covers Google's API-design and ownership rules.
  The names are deliberately distinct so the installer does not overwrite
  either one. <https://github.com/apollographql/skills>

**How to update this skill.**

1. Re-read the original guide and diff it against the entrypoint and references; the
   guide's own table of contents is the checklist.
2. Keep the "Library vs. Application Split" framing -- many rules change
   meaning without it.
3. Update the Clippy lint map when lints are renamed or added, and verify
   lint names against the Clippy index.
4. Refresh the `Checked against` stamp below.
5. Preserve the naming rule of the source: `use` one module per statement, no
   glob imports, types unqualified. The skill should model the style it
   describes.

Checked against: 2026-10-22 (Google Rust Style Guide as published on that date).
