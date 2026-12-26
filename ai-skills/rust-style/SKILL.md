---
name: rust-style
description: Write, review, or refactor Rust using Google Rust style conventions. Use for Rust implementation, API design, and style decisions. Skip tool installation, build setup, and incidental mentions.
metadata:
  audience: agents
  auth: none
---

# Idiomatic Rust: The Google Rust Way

Follow the project's documented conventions, supported toolchain and nearby
code first. Use the Google guide for decisions the project leaves open.
Keep changes focused on the requested implementation or review.

## The Library vs. Application Split

Every API-design rule below is interpreted through this distinction. Decide which
side of the line the code is on before applying any of them.

| | Library code | Application code |
|---|---|---|
| Audience | Other projects (apps or other libraries) | A single application |
| Problem | Relatively general | Specific |
| API-design rules | Binding | Strong recommendation |
| Bias | Flexibility, performance, future-proofing | Simplicity and directness |

Application code should favor what the immediate need requires. Avoid premature
generalization, speculative traits, and abstraction for its own sake.

## Review checklist

- Check ownership and borrowing before cloning or introducing shared state.
- Choose error handling that callers can use. Make invalid states hard to
  construct and distinguish semantically different values with types.
- Check API compatibility, trait bounds and feature flags for libraries.
- Verify safety contracts and lifetime assumptions at each unsafe boundary.
- Use the project's Rust edition, formatter and lint configuration. Run
  relevant checks and report anything that could not be verified.

## Choose the relevant reference

- [Design examples](references/design.md) for ownership, error handling,
  newtypes, API stability and automated refactoring.
- [Organization and formatting](references/organization.md) for modules,
  imports and formatting.
- [Interfaces](references/interfaces.md) for borrowing, parameters, accessors,
  types, traits and concurrency.
- [Public APIs](references/public-api.md) for naming, documentation, unsafe
  code and compatibility.
- [Implementation and Clippy](references/implementation.md) for implementation
  choices, review examples and lint names.
- [Sources and maintenance](references/maintenance.md) when updating the guide.

## Limitations

- This skill encodes Google's conventions, not a universal Rust standard. Where
  they conflict with the official Rust style guide, the official guide wins
  unless the Google guide says otherwise.
- Platform-specific rules (Chrome, Fuchsia, Chromium build layout) are marked
  inline and are not general advice.
- It does not pin toolchain versions, dependency choices, or a crate layout for
  your repository; those follow your project's own conventions.
- It does not replace the compiler, `rustc` lints, or clippy.
