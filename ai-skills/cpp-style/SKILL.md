---
name: cpp-style
description: Write, review, or refactor C++ using Google C++ style conventions. Use for C++ implementation, API design, and style decisions. Skip tool installation, build setup, and incidental mentions.
metadata:
  audience: agents
  auth: none
---

# Idiomatic C++: The Google C++ Way

Follow the project's documented conventions, supported toolchain and nearby
code first. Use the Google guide for decisions the project leaves open.
Keep changes focused on the requested implementation or review.

## Rule Tiers

Not every Google C++ rule is universal. Three tiers are used throughout this
skill and its references:

| Tier | Meaning | How to apply |
|---|---|---|
| **Portable** | General Google C++ style, valid in any codebase | Apply by default |
| **Google-internal** | Google-specific practice (`absl` types, the no-exceptions policy, cpplint, google3 build rules) | Apply only in Google codebases; otherwise mention it as an option |
| **Platform-specific** | Scoped to a platform (Windows code, COM/ATL) | Apply only on that platform |

Check the applicable tier before adopting a rule.

## Core principles

Prefer readable interfaces, explicit ownership, local consistency and portable
constructs. Check the configured language version before applying the guide's
C++20 baseline. Keep performance exceptions tied to measurements.

## Choose the relevant reference

- [Headers and scoping](references/headers-and-scoping.md) for include order,
  guards, namespaces, linkage and local variables.
- [Classes and functions](references/classes-and-functions.md) for constructors,
  copy and move semantics, inheritance, parameter passing and overloads.
- [Modern C++](references/modern-cpp.md) for ownership, smart pointers,
  exceptions, RTTI, casts, types, templates and portability.
- [Naming](references/naming.md) for identifiers and abbreviations.
- [Comments and inclusion](references/comments-and-inclusion.md) for interface
  documentation and terminology.
- [Formatting](references/formatting.md) for layout questions that remain
  after applying the repository's formatter.

## Review checklist

Check that headers are self-contained, lifetimes and transfers are clear, and
conversions are intentional. Review casts, exception use and type deduction
against the project's policies. Separate correctness issues from preferences.

## Tooling Map

| Tool | Enforces | Notes |
|---|---|---|
| `clang-format` (Google style) | Line length, indentation, whitespace, braced lists, initializer lists | The guide's Formatting section is largely a `clang-format` config |
| `cpplint.py` | The guide's own style checks | The guide recommends it explicitly; it has both false positives and false negatives |
| `clang-tidy` (`google-readability-*`, `google-runtime-*`, `modernize-*`, `performance-*`, `bugprone-*`) | The judgment rules a formatter cannot | Match the project's existing check selection |
| Compiler warnings (`-Wall -Wextra`, warnings as errors) | Correctness issues | On MSVC, warning level 3 or higher with warnings as errors |

## Limitations

- This skill encodes Google's conventions, not a universal C++ standard. Where
  it conflicts with the project's own conventions, follow the project --
  including its exceptions to these rules.
- It does not cover build systems, dependency management, testing frameworks,
  or performance tuning beyond what the guide says.
- Google-internal rules (`absl` types, the no-exceptions policy) are marked as
  such and are not universal.
- It does not replace the compiler, `clang-tidy`, or the project's own linters.

See [sources and maintenance](references/maintenance.md) when updating the guide.
