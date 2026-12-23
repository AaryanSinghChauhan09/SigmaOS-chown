# AGENTS.md — SigmaOS-chown

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- Single `main` branch; feature branches only for work needing tests.
- Tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  tool where applicable.

## Component notes

- chown(1)-compatible owner/group changer
- Faithful port of GNU coreutils chown.c + chown-core.c +
  lib/userspec.c: getopt_long "HLPRcfhv" with -H/-L/-P traversal
  flags, --dereference/--no-dereference, --from, --reference,
  --preserve-root/--no-preserve-root, -R/-c/-f/-v/-h.
- parse_user_spec_warn: ':' separator with '.' fallback emitting
  "warning: '.' should be ':'" (GNU-exact punctuation).
- fts-equivalent walker: stat operands/lstat children, FTS_NOSTAT
  optimization, FTS_DNR emits no postorder DirPost chown, ancestor
  cycle detection, dev+ino preserve-root failsafe, operand trailing
  slash normalization per fts_open ("//" preserved, "///" -> "/").
- RCH_status restricted_chown: openat+fstat+fchownat with chownat
  fallback, SAME_INODE check, "neither symbolic link nor referent"
  -h diagnostics, verbose describe_change incl. failed-stat paths.
- NSS via libc (getpwnam/getgrnam/getpwuid/getgrgid) — same precedent
  as SigmaOS-id; unsafe confined to src/lib.rs.
- Known divergence: GNU prints uninitialized stat_buf uid in verbose
  "from X" output when fstatat fails on dangling symlinks —
  nondeterministic; SigmaOS uses deterministic lstat fallback.
- Differential contract: stdout/stderr/exit + resulting tree
  ownership byte-identical to GNU chown 9.4.

## Repository Skill

- Read `.agents/skills/sigmaos-chown-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
