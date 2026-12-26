## Sources and Maintenance

**Original resource.** This skill is derived from the Google C++ Style Guide:
<https://google.github.io/styleguide/cppguide.html>
(upstream source: `google/styleguide`, file `cppguide.md`).

The guide's eight goals -- the reasons a rule exists when the rule alone looks
arbitrary -- are listed under [Core Principles](#core-principles) below.
Keep them in mind when extending the skill: a rule that serves none of them
probably does not belong.

The guide also states that its own code snippets are illustrative, not
templates: many are missing comments and technical details that real code
requires. Do not copy them verbatim into a codebase.

**Related resources:**

- Google C++ Style Guide (source of this skill) --
  <https://google.github.io/styleguide/cppguide.html>
- cpplint (the guide's own linter) -- <https://github.com/cpplint/cpplint>
- clang-format documentation -- <https://clang.llvm.org/docs/ClangFormat.html>
- clang-tidy checks list -- <https://clang.llvm.org/extra/clang-tidy/checks/list.html>
- C++ Core Guidelines -- <https://isocpp.github.io/CppCoreGuidelines/CppCoreGuidelines>
  (a different guide, useful as a counterpoint; this skill follows Google's rules)

**Sibling skills:**

- `rust-style` (in this repository) -- the same distillation pattern applied to
  the Google Rust Style Guide, including the tier-tagging convention.
- `spf13/go-skills` -> `go` -- the structural template for language-guide
  skills. <https://github.com/spf13/go-skills>

**How to update this skill.**

1. Re-read the original guide and diff it against the entrypoint and references; the
   guide's own table of contents is the checklist.
2. Keep the tier tags current. A rule that moved between tiers (for example, an
   `absl`-specific practice becoming general) must have its tag changed in
   `SKILL.md` and in every `references/` file that repeats it.
3. Update the Tooling Map when a linter check is renamed or added, and verify
   names against the clang-tidy checks list.
4. Refresh the `Checked against` stamp below.
5. Preserve the guide's own principle: optimize for the reader. If a rule
   cannot be explained in one line, it probably belongs in `references/`.

Checked against: 2026-10-22 (Google C++ Style Guide as published on that date).

## Core Principles

The guide's stated goals -- use them to judge a rule that seems arbitrary.

1. **Style rules should pull their weight.** The benefit must justify asking
   every engineer to remember the rule. This mostly explains the rules the
   guide does *not* have.
2. **Optimize for the reader, not the writer.** Code outlives its authors, so
   most time is spent reading it. Leave a trace for the reader when something
   surprising happens -- a `std::unique_ptr` at the call site says "ownership
   transfers here" unambiguously.
3. **Be consistent with existing code.** Consistency frees attention for real
   problems and is what makes formatting and `#include` tooling work. Apply it
   locally first (per file, per related set of interfaces). It is a tie-breaker,
   not a reason to keep an old style.
4. **Be consistent with the broader C++ community when appropriate.** A widely
   accepted idiom is a good default -- unless the standard feature is flawed or
   does not fit the codebase.
5. **Avoid surprising or dangerous constructs.** Some C++ features are more
   surprising than they look. Waivers here have a high bar.
6. **Avoid constructs the average C++ programmer would find tricky.** Code
   ownership changes over time; today's understood code is next year's
   mystery.
7. **Be mindful of scale.** At 100M+ lines, avoid polluting the global
   namespace and avoid shortcuts that scale badly.
8. **Concede to optimization when necessary.** Performance work may override
   the rules above.
