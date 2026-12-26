# Implementation Details

- **Do not overuse type inference.** Add explicit types where a reader cannot
  infer them -- the result of `.into()`, `.parse()`, or a long iterator chain.
  Annotate the variable declaration, not a turbofish; use `_` if the compiler
  forces a turbofish.
- **Prefer pattern matching over check-then-unwrap.** `if let Some(v) = opt`
  proves to the compiler that a panic is impossible; `if opt.is_some() { opt.unwrap() }`
  proves nothing.
- **Prefer `expect` over `unwrap`.** `expect` documents why the panic cannot
  happen; `unwrap` leaves the reader guessing.
- **Do not omit patterns when matching `#[non_exhaustive]` enums.** List the
  variants you care about; put the rest in the wildcard arm, or use `if let` /
  `let ... else {}` when only one variant matters.
- **Give assertions context.** Use the format-string argument of `assert!` to
  say why the assertion should hold and what its failure means -- especially
  when you would otherwise add a comment, or when users will see the failure.
- **Keep iterator chains readable.** Do not build long chains with conditionals
  and side effects, do not construct a chain in a `for` loop header (bind it to
  a variable first), and prefer a `for` loop over `.for_each()`. Short chains
  like `.iter().any(...)` are better than the equivalent loop.
- **Prefer `format!`/`write!`** for concatenating more than two strings and
  for substituting into a literal.

```rust
// Avoid: check-then-unwrap.
if option.is_some() {
    use_value(option.unwrap());
}

// Idiomatic: the match arm proves the panic cannot happen.
if let Some(value) = option {
    use_value(value);
}
```

```rust
// Idiomatic: the assertion explains itself in the failure log.
assert!(
    values.is_sorted(),
    "`values` is populated from a `PriorityQueue`, so we expect it to be sorted"
);
```

## Anti-Patterns Agents Commonly Generate

Watch for these specifically -- they are the usual review findings:

- `.unwrap()` everywhere instead of `expect` with a reason, or `Result`
  propagation with `?`
- `&String`, `&Vec<T>`, or `&Option<T>` parameters
- `Rc`/`Arc` reflexively for any shared data
- `.clone()` used to silence a borrow-checker error
- `bool` parameters whose meaning is only in a comment
- Glob imports (`use foo::*`)
- `use foo::{Bar, baz::Baz}` mixing modules in one statement
- `catch_unwind` for error recovery
- `unwrap()` after `is_some()`/`is_ok()`
- Long iterator chains with side effects, or chains built inside `for` headers
- Public enums and public-field structs without `#[non_exhaustive]`
- `type` aliases where a newtype was needed to prevent mixing units

## Clippy Lint Map

Run `cargo clippy --all-targets --all-features -- -D warnings` and treat these
lints as the machine-checkable form of the rules above.

| Rule | Lint |
|---|---|
| `&Vec<T>` / `&String` parameter | `ptr_arg` |
| `&Box<T>` parameter | `borrowed_box` |
| Custom method that duplicates a std trait | `should_implement_trait` |
| `new()` without `Default` | `new_without_default` |
| `len()` without `is_empty()` | `len_without_is_empty` |
| Public enum missing `#[non_exhaustive]` | `exhaustive_enums` |
| Wrong `as_`/`to_`/`into_` self convention | `wrong_self_convention` |
| Missing match arm on `#[non_exhaustive]` enum | `non_exhaustive_omitted_patterns` (rustc) |

Use `#[expect(lint)]` over `#[allow(lint)]`, with a justification comment.
(This comes from the Apollo handbook, not the Google guide -- see
[Sources and Maintenance](maintenance.md).)
