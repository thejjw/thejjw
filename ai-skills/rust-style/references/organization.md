# Code Organization and Imports

- **Name source files and leaf modules after the primary item**: `Foo` lives in
  `foo.rs` / `mod foo`.
- **Leaf modules hold the implementation.** A non-leaf module should contain
  only `mod` declarations and `re-exports`, not definitions.
- **No glob imports.** Allowed only in narrow cases: `use super::*` inside an
  inline module, `use enum::*` in that enum's own methods, and
  `pub use submodule::*` in a non-leaf module. Do not define preludes.
- **One module per `use` statement.** No `::` inside the `{ .. }` block:

  ```rust
  // Idiomatic
  use foo::Foo;
  use foo::bar::{Bar, Baz};

  // Avoid
  use foo::{Foo, bar::Bar};
  ```

- **Import traits locally**, inside the function body, unless the trait's
  methods are used throughout the file.
- **Qualify top-level function calls with the module name**: `mem::transmute(y)`.
  Unqualified lowercase names are assumed local, so `foo()` should mean "from
  this module".
- **Types and traits are used unqualified**: `use regex::Regex;` then `Regex`.
  Qualify only to resolve an ambiguity (`io::Error`), or when a large group of
  types shares one module (such as `rustc_hir`).

### Formatting

Use rustfmt (`cargo fmt`, or `git cl format` in Chromium). Google-specific
settings: `max_width = 100`, lowercase hex literals, formatted macro matchers.

`#[rustfmt::skip]` is allowed only for manual alignment of related lines or
for generated code -- never for personal style preference.
