# Ownership and Borrowing

- Prefer unique ownership and borrowing over `Rc`/`Arc`.
- Clone only for genuine deep copies. Cloning an `Rc`/`Arc` pointer is a
  refcount bump, not a deep copy, and is an expected way to share.
- Do not reach inside a poisoned mutex, however tempting the use case looks.

## Function Inputs and Outputs

- **Return iterators** (`impl Iterator` or a concrete iterator) rather than
  `Vec<T>` in library code. In application code, returning `Vec<T>` is fine
  when it simplifies the code and flexibility/performance gains are not
  clearly needed.
- **Accept iterators or `impl IntoIterator`** instead of slices in library code
  when the function only needs to iterate. Application code may accept `&[T]`.
- **Accept `impl Into<T>`** in library APIs when call-site ergonomics dominate;
  balance it against code bloat. Application code should almost never use
  `impl Into<T>` parameters.
- **Pair an important `From` impl with an explicit constructor**: `new()`,
  `new_with_foo()`, or `from_foo()`.

### Accessor naming

| Method | Meaning |
|---|---|
| `foo()` | Getter returning `T` by value |
| `foo_mut()` | Getter returning `&mut T` |
| `take_foo()` | Clears the value (to `None` or a default) and returns the old value |
| `set_foo()` | Setter taking `T` by value |
| `with_foo()` / `with_mut_foo()` | Closure accessor: `object.with_foo(\|foo\| frob(foo))` |
| `replace_foo()` | Setter that returns the old value |

Closure accessors are the right choice when the field sits behind interior
mutability (`Mutex`, `RefCell`), or when a setter would require an expensive
clone.

## Types

- Newtype over type alias for semantically distinct, API-worthy, or
  confusable types.
- Named fields over tuples (except newtype tuple structs and very local
  contexts).
- Derive what you can: prefer `#[derive(...)]` over a hand-written impl.

## Traits

- Implement the standard-library trait when one matches the method's purpose
  and behavior -- `impl FromStr` rather than a custom `fn from_str`.
- Define a trait only to enable generic programming, to accept/return
  `impl Trait` or `dyn Trait`, or to define an extension trait. Do not define
  traits to organize code.
- **Prefer generics over `dyn Trait`** in library parameters, except where code
  size matters.
- **Extension traits** add methods to a type from another crate. Name them with
  an `~Ext` suffix (`ForeignTypeExt`), and let the team that owns the original
  type own the extension trait.
- Low-level library code should anticipate trait impls users will need;
  application code adds them as needed.

Per-trait guidance:

| Trait | Guidance |
|---|---|
| `Copy` | Implement when it is reasonably clear the type will stay `Copy` |
| `Clone` | Most types should implement it, unless they represent an external resource |
| `Default` | Implement when the type has a `new()` or a default state |
| `PartialEq` | Prefer over `Eq` when `==` is the only need |
| `PartialOrd` | Prefer over `Ord` when `<`/`>` is the only need |
| `Hash` + `Eq` | Implement for types likely used as map keys or cached |
| `Ord` | Implement when the type has a clear total ordering |

Options structs (all-public fields used as a bag of options) should implement
`Default` so callers can use struct-update syntax.

## Concurrency

- Never reach into a poisoned mutex.
- `catch_unwind` is prohibited in first-party Rust code. It only works under
  `panic=unwind`, and Chrome, Android, and Fuchsia all require `panic=abort`.
  (Defense-in-depth use is acceptable only where `panic=unwind` is in play and
  the result is never relied upon.)
- Platform-specific rules, marked as such: Chrome does not use `async`/`.await`
  or `std` thread spawning; Fuchsia uses `fuchsia_sync::Mutex`.
