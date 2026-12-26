# <Feature name>

<!-- One file per user-visible feature in docs/features/<feature>.md. Behaviour level and short enough to drive
     without reading the source. Update it in the same PR as the change. -->

## Sub-features

- <!-- each thing a user can do here, including modes and gated variants (flag name) -->

## How to get to it (user POV)

- <!-- every entry point: screen, menu, shortcut, deep link, command -->

## Driving it

- <!-- the exact commands or driver steps that reach it; what to wait on (an observable end state, never a sleep) -->
- Paths to cover: success, cancel, error, empty, persistence (reload or restart round trip).

## Side effects to check

- <!-- what the feature stores, sends or writes, and how to inspect it -->

## Gotchas

- <!-- what usually lies: caches, stale builds, flaky timing, state left over from a previous run -->
