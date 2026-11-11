---
name: rust-ownership-audit
description: Find and refactor Rust code that appeases the borrow checker instead of fixing ownership — clone/collect to end borrows, god structs, mem::take checkouts, needless Rc<RefCell>/Arc<Mutex>, lifetime hacks, untyped index handles, per-call allocation. Use when asked to audit, review, clean up or refactor Rust code quality, and whenever you are about to work around a borrow-checker or lifetime error with a clone, collect, take, wrapper, 'static or unsafe.
---

# Rust ownership audit

Core rule: **a borrow-checker error is a design signal about ownership. Fix
the ownership, not the error.** Passing tests prove behaviour, not design —
code can match every golden output while cloning in hot loops and flattening
every type into one struct.

Use this skill two ways:

- **While writing code:** before adding a `.clone()`, `.collect()`,
  `mem::take`, `Rc<RefCell<_>>`/`Arc<Mutex<_>>`, `'static` bound, `Box::leak`
  or `unsafe` to make an error go away, check the matching rule below and
  restructure instead. If the workaround really is right, it must fit one of
  the rule's "Legitimate" cases.
- **As an audit:** follow the workflow at the end.

## Rules

### 1. No god structs

- **Smell:** one struct owns everything; many `impl Foo` blocks in one huge
  file; methods take `&mut self` but touch one or two fields, so callers can't
  hold borrows of other fields at the same time.
- **Find:** files over ~1,500 lines; functions flagged by
  `clippy::too_many_lines`; methods whose bodies use few `self.` fields.
- **Fix:** split state into components that own their data. Write functions
  that borrow only what they use (`fn step(phys: &mut Physics, map: &Map)`).
  Inside a method, split borrows with `let Self { a, b, .. } = self;`.

### 2. Every `.clone()` must be explainable in one sentence

- **Smell:** clone right before a call just to end a borrow; cloning a whole
  collection to iterate it while mutating; clones inside loops; `foo =
  bar.clone()` that could reuse `foo`'s allocation.
- **Find:** `redundant_clone`, `implicit_clone`, `needless_pass_by_value`,
  `unnecessary_to_owned`, `assigning_clones`, `large_types_passed_by_value`.
  (`clone_on_ref_ptr` only asks for `Arc::clone(&x)` spelling — it is style,
  not an ownership smell, so it is left out.)
- **Fix:** take `&T` / `&str` / `&[T]`; reorder so the last use moves; use
  `Cow` when ownership is conditional; `Arc` only for genuinely shared,
  immutable data; `clone_from` to reuse allocations.
- **Legitimate:** an owned copy that must outlive its source or cross a
  task/thread boundary (`tokio::spawn`, channels); cheap `Copy`-like handles;
  tests.

### 3. Don't `collect()` just to end a borrow

- **Smell:** `.collect::<Vec<_>>()` that is immediately iterated again, or a
  snapshot of a collection taken only so the collection can be mutated.
- **Find:** `needless_collect`, `format_collect`.
- **Fix:** chain iterators or return `impl Iterator`. To mutate the source use
  `retain` / `retain_mut` / `iter_mut` / `drain`. Otherwise do it in two
  phases and collect the minimal thing — keys or indices, not whole structs —
  then apply the changes.
- **Legitimate:** the result is stored, returned, sorted, indexed, or iterated
  more than once.

### 4. No `mem::take` "checkouts"

- **Smell:**
  ```rust
  let mut x = std::mem::take(&mut self.x);
  self.work(&mut x)?;   // `?` or a panic leaves self.x empty
  self.x = x;
  ```
  Any early return, panic or reentrant call sees a hollowed-out `self`.
- **Find:** `mem::take` / `mem::replace` / `Option::take` where the same field
  is assigned back later in the same function.
- **Fix:** make `work` take the specific fields it needs instead of
  `&mut self` (usually rule 1 again).
- **Legitimate:** flushing an accumulator or moving out of a value you are
  done with, e.g. `records.push(mem::take(&mut field))`; `Option::take` in a
  state machine transition.

### 5. Don't swap one appeasement for another

- **Smell:** `Rc<RefCell<T>>` / `Arc<Mutex<T>>` wrapped around state that has
  one clear owner; runtime `BorrowMutError` panics; a `std::sync::Mutex` (or
  `RefCell` borrow) held across `.await`; replacing clones with
  `Rc<RefCell>` and calling it a fix.
- **Find:** `await_holding_lock`, `await_holding_refcell_ref`, `rc_buffer`;
  grep for `RefCell`, `Mutex<`, `RwLock<`.
- **Fix:** a single owner passing `&mut`, or an owning task reached by message
  passing (channel/actor). Keep lock scopes short and drop guards before
  `.await`.
- **Legitimate:** state that is genuinely shared between concurrent tasks;
  `tokio::sync::Mutex` when a lock must span an await.

### 6. No lifetime appeasement

- **Smell:** `Box::leak`; `'static` bounds added only to make something
  compile; `unsafe`, raw pointers or `transmute` used to extend a lifetime or
  dodge aliasing rules.
- **Find:** grep `Box::leak`, `transmute`, `as *const`, `as *mut`, new
  `unsafe`; `undocumented_unsafe_blocks`.
- **Fix:** restructure so the owner outlives the borrower, or own the data.
  Every `unsafe` block needs a `// SAFETY:` comment stating the invariant.

### 7. Index handles must be typed

- **Smell:** raw `usize` passed around as a handle into a `Vec` to avoid
  references; stale indices after a removal silently point at the wrong item.
- **Fix:** newtype IDs (`struct RuleId(u32)`); generational indices or a
  slotmap/`HashMap` keyed by ID when items are removed.

### 8. No per-call allocation in hot paths

- **Smell:** fresh buffers allocated every frame/request/line; `format!` or
  `to_string()` inside loops; `to_string()` just to compare.
- **Find:** profile first (`heaptrack`, `dhat`, `cargo flamegraph`);
  `useless_vec`, `inefficient_to_string`, `format_collect`.
- **Fix:** reuse buffers (`clear()` keeps capacity); `&mut Vec<T>` /
  `&mut String` out-parameters; `with_capacity`; `write!` into a reused
  `String`; compare `&str`.
- Only claim a performance fix with before/after numbers. In code that runs
  once per API request or config apply, readability wins over micro-savings.

## Audit workflow

1. **Scope.** Audit what the user named; otherwise the current diff. A
   whole-repo audit is only on request — then go crate by crate and report
   before changing anything large.
2. **Opt-in lint pass.** Most of these lints are pedantic/nursery/restriction
   and off by default. Run once in the foreground (don't poll), without
   editing any config:
   ```bash
   cargo clippy --all-targets --all-features -- \
     -W clippy::redundant_clone -W clippy::implicit_clone \
     -W clippy::needless_pass_by_value -W clippy::unnecessary_to_owned \
     -W clippy::assigning_clones \
     -W clippy::large_types_passed_by_value -W clippy::needless_collect \
     -W clippy::format_collect -W clippy::await_holding_lock \
     -W clippy::await_holding_refcell_ref -W clippy::rc_buffer \
     -W clippy::undocumented_unsafe_blocks -W clippy::too_many_lines \
     2>&1 | tee "$SCRATCH/ownership-lints.txt"
   ```
   (`$SCRATCH` = your scratchpad directory.) Hits repeat across lib/bin/test
   targets, so de-duplicate by `-->` location before summarising by lint and
   file. `too_many_lines` is noisy — use it only to pick rule-1 candidates.
3. **Grep for what lints miss:** `mem::take`/`mem::replace` with a later
   write-back (rule 4), `Box::leak`/`transmute`/`unsafe` (rule 6),
   `.collect::<Vec` followed by a loop over the source (rule 3), and the
   largest files (rule 1).
4. **Classify every hit** as *appeasement* or *legitimate* using the rules'
   "Legitimate" cases. Don't fix lint output mechanically — a lint hit is a
   lead, not a verdict. `--fix` is acceptable only for a single lint
   (`-A clippy::all -W clippy::<lint>`) after every one of its hits has been
   classified as appeasement, and the resulting diff must be reviewed by
   hand. It leaves pointless `let x_clone = x;` aliases and `field: field`
   behind; remove those too.
5. **Fix in small commits, one smell per commit**, following AGENTS.md. Lock
   behaviour first: make sure tests cover the code being restructured, and add
   focused ones if they don't. Prefer changing who owns the data over adding
   wrappers.
6. **Verify** with `just ci`. Report what was fixed, what was left as
   legitimate (one line why), and anything too large to fix in passing.

## Keystone notes

- **Leptos (`web-ui/`):** cloning values into `move` closures and cloning
  signals/resources for each view is idiomatic. Apply rule 2 only to large
  data cloned per render or per event, not to closure captures.
  `redundant_clone` hits in `view!` code are usually genuine last-use clones
  (`{item.clone()}`, `title=x.clone()`); the compiler catches any that
  aren't.
- **Leptos signal reads:** `config.get().field.clone()` clones the whole
  value and then the field. In a reactive closure use
  `config.with(|c| c.field.clone())`; to seed form state in a component body,
  read once with `let current = config.get_untracked();` and move fields out.
  Reads like `error.get().is_some()` on small values aren't worth changing.
- **Tests:** clones, `unwrap()` and `collect()` in `#[cfg(test)]` code are out
  of scope unless they make a test wrong.
- **Daemon:** async with Tokio — rule 5's `.await` checks matter most here.
  Per-request work is not a hot loop; log/query parsing (e.g.
  `daemon/src/blocky/querylog.rs`) and firewall rule generation are the
  places where rule 8 may apply.
- Existing `mem::take` uses in `blocky/querylog.rs`, `blocky/db.rs` and
  `caddy/apply.rs` are accumulator flushes — legitimate under rule 4.
- Rule-1 candidates by size: `core/src/lib.rs`, `daemon/src/snapshots.rs`,
  `daemon/src/main.rs`. Large is not automatically wrong; check whether
  methods borrow far more than they use.
- Restructuring must preserve privilege separation and the typed
  `core/` request/response models (see AGENTS.md).
