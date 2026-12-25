## Why

`validate_return_to` (`src/handlers/login.rs:47`) confines `return_to` to `return_to_prefix` with a boundary-aware prefix check, but accepts dot-segments. `/app/../admin` passes for prefix `/app`, and the browser normalises the `Location` to `/admin`. The redirect stays same-origin, so this is not an open redirect, but the prefix no longer confines anything.

## What Changes

- `return_to` values whose path contains a `.` or `..` segment are rejected, including the percent-encoded spellings browsers treat as dot-segments (`%2e`, `.%2E`, `%2e%2e`, …).
- `return_to` values whose path contains an encoded slash (`%2f`), encoded backslash (`%5c`), encoded percent sign (`%25`) or a semicolon (literal or `%3b`), or a `%` that does not start a valid escape, are rejected, because proxies and application servers behind the browser can turn those into dot-segments.
- The same rule applies to `return_to_prefix` at config build (it is validated by the same function) and to the callback's final composed-redirect guard.
- **Behaviour tightening**: a `return_to` such as `/app/./page` or `/app/page;v=1`, previously accepted, now gets `400 invalid return_to`; a `return_to_prefix` breaking either rule now fails `build()`.

## Capabilities

### New Capabilities
- `return-to-validation`: the rules a post-login redirect target must satisfy, as far as prefix confinement, dot-segments and proxy-reinterpreted separators are concerned.

### Modified Capabilities

None.

## Impact

- `src/handlers/login.rs` (`validate_return_to`, public, re-exported at the crate root — signature unchanged, accepts fewer inputs).
- `src/handlers/callback.rs` (`is_safe_composed_redirect`).
- `src/config.rs` only through `validate_return_to` (`InvalidReturnToPrefix`).
- README "Security notes" and CLAUDE.md describe the rule set.
