# Core Principles

### 1. Ownership over sharing

Rust can express object graphs without shared-ownership pointers. Reach for
`Rc`/`Arc` only when the alternative ownership structure is unreasonably
complex to write, read, or maintain -- and say so in review.

```rust
// Idiomatic: borrow the data.
fn first_word(text: &str) -> &str {
    text.split_whitespace().next().unwrap_or_default()
}

// Avoid: shared ownership by default.
fn first_word(text: Arc<String>) -> Option<String> {
    text.split_whitespace().next().map(str::to_owned)
}
```

### 2. Borrow before you clone

`.clone()` is a deep copy. Use it when you genuinely need an independent copy,
not as a way around the borrow checker. If the borrowing relationships become
excessively complex, a clone is a pragmatic choice -- but a deliberate one.

```rust
// Idiomatic: borrow.
fn len_of(text: &str) -> usize {
    text.len()
}

// Avoid: clone to escape a borrow that could be restructured.
fn len_of(text: &String) -> usize {
    text.clone().len()
}
```

### 3. Accept the most flexible reference you can

Function parameters should accept borrowed data in a form that does not force
the caller into a particular container.

| Accept | Instead of | Why |
|---|---|---|
| `&T` | `&Box<T>` | Borrow the data inside the box |
| `&[T]` | `&Vec<T>` | Accept any slice, not one container |
| `&str` | `&String` | Accept a string slice, not an owned string |
| `Option<&T>` | `&Option<T>` | Borrow the data inside the Option |

Exception: non-linear character data such as `Rope`/`Cord`, where the rope *is*
the representation.

### 4. Choose the error mechanism deliberately

| Situation | Use | Example |
|---|---|---|
| Failure is obvious, caller needs no detail | `Option` | `checked_add(a, b) -> Option<u32>` |
| Failure is recoverable, caller needs to branch on the cause | `Result` | `open_file(path) -> Result<File, io::Error>` |
| An invariant was violated -- this is a bug | `panic!` | index out of bounds in `Vec::remove` |

`panic!` is for defects, not for anticipated outcomes. Panics are not a
recoverable error channel: `catch_unwind` does not work under `panic=abort`
(Chrome, Android, Fuchsia), and it is prohibited in first-party code anyway.

### 5. Make illegal states unrepresentable

```rust
// Idiomatic: the compiler enforces the choice.
enum SortOrder {
    Ascending,
    Descending,
}

fn sort(items: &mut [Item], order: SortOrder) {
    // ...
}

// Avoid: `true` meaning "descending" is a comment, not a type.
fn sort(items: &mut [Item], reverse: bool) {
    // ...
}
```

Use `bool` only when the meaning is self-evident. Otherwise use an enum, or
document the flag inline at the call site.

### 6. Use newtypes when types must not be confused

```rust
// Idiomatic: Celsius and Fahrenheit cannot be mixed up.
struct Celsius(f64);
struct Fahrenheit(f64);
```

A type alias (`type Celsius = f64;`) creates no new type -- it only renames one.
Prefer a newtype when the type has notable semantics, deserves its own API,
may change its representation later, or is easy to mix up with a sibling.

Prefer named fields over tuple structs for anything with more than one field;
`.0`/`.1` stop being readable immediately.

### 7. A public API is a long-term contract

Mark publicly exposed enums `#[non_exhaustive]` so adding a variant later is
not a breaking change, and so downstream `match` statements must keep a
wildcard arm. The same applies to public structs with public fields.

```rust
// Idiomatic: callers must handle future variants.
#[non_exhaustive]
pub enum Shape {
    Circle,
    Square,
    Triangle,
}
```

Exception: enums describing an existing ontology (`Color`), two-state enums
that could be `bool`, or a team committed to fixing breakages in one sweep.

### 8. Write code that automation can rewrite

Google runs Large-Scale Changes (LSCs) across entire codebases. Consistency is
what makes those refactorings possible.

- One module per `use` statement (`imports_granularity = Module`)
- No glob imports
- Types referenced unqualified (`Regex`, not `regex::Regex`)
- Top-level functions called as `module::function()`
