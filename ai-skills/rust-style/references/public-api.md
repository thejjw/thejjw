# Naming

- Follow the standard library's method naming. Use `as_`/`to_`/`into_` prefixes
  for conversions with the matching `self` convention.
- Lifetimes get descriptive names. Single-letter lifetimes are fine only for a
  simple input-to-output relation or a local higher-ranked bound; more than
  two such local lifetimes calls for real names.
- Generic parameters get a short name hinting at the kind of thing they
  represent, ideally derived from the primary trait bound. `T`/`U` are fine in
  unbound APIs like `Vec<T>`.
- Constructors: `new()`, `new_with_foo()`, or `try_new()` when it returns a
  `Result`. Conversions: `from_foo()` paired with a `From` impl.
- Avoid abbreviations and initialisms that someone outside the project is
  unlikely to know. Do not abbreviate by deleting letters inside a word.

## Documentation

- Document public APIs. Add examples where they earn their place, and always
  document panic conditions.
- Document invariants for `unsafe` functions and traits.
- Do not restate the code. `/// Removes an element.` on `pub fn remove_element`
  adds nothing -- omit it instead.
- `///` documents the item below it; `//!` documents the module or crate and
  belongs at the top of the file. Use `//` for implementation comments, TODOs,
  and commented-out code.
- Comments should explain *why*, not *what*. Use Markdown in doc comments, and
  prefer hand-written doc comments over macro-generated ones.

```rust
/// Finds the first `FooItem` with the given `name`, or `None` if not present.
// TODO(crbug.com/12345) - `name` should be `&str`, not `String`.
pub fn get_named(items: &[FooItem], name: String) -> Option<&FooItem> {
    // ...
}
```

## Unsafe and Unstable Features

- Do not write `unsafe` unless there is no safe way to do the same thing.
- Encapsulate `unsafe` in a safe abstraction, isolated from business logic --
  ideally in its own crate with few dependencies.
- Every `unsafe` block needs a `SAFETY:` comment explaining why the code is
  correct, plus a technical justification: why there is no equivalent safe
  implementation, and benchmarks if the reason is performance.
- Do not use unstable features. Platform exceptions exist (Android Embedded
  may require them; Chrome may blanket-approve a short list with a clear path
  to stabilization).

## Public API Stability

- `#[non_exhaustive]` on publicly exposed enums and on public structs with
  public fields (see Core Principles).
- `#[must_use]` on functions whose result cannot be ignored -- pure functions,
  and any function returning an error or critical information. If the return
  type is already `#[must_use]` (as `Result` is), the function needs no
  annotation.
- `#[must_use]` on types meant to be returned by such functions: error types,
  or lazily evaluated computations.
- Implement `len()` together with `is_empty()`.
- Treat `#[doc(hidden)]` items as private. Do not access them unless you own
  the code.
- Mark a public function `const` only if you expect it to stay `const`;
  removing `const` later is a breaking change.
- Do not run code before `main()` (no `ctor`-style constructors).
- Avoid operator overloading for non-mathematical purposes.
