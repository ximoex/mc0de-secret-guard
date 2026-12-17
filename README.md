# mC0de Secret Guard v1.0.4

Local secret and credential exposure scanner. Free, read-only, offline CLI for Node.js 18+. Detects **potential** exposure — not confirmed compromise or live credential validity.

## Features
- **Quick / Full / Release modes** — high-confidence signatures, contextual + entropy heuristics, or release hygiene checklist (no fabricated Git/package claims).
- **Versioned rule registry (v1.0.0)** — AWS identifiers & contextual secrets, GitHub/GitLab tokens, Slack tokens & webhooks, Stripe secret/restricted keys (not publishable), Google API keys, OpenAI-style keys, npm tokens, bearer tokens, JWT-shaped strings, database URLs with credentials, PEM/SSH private keys (including encrypted), contextual password/API key assignments, bounded entropy with context (full/release).
- **Bounded, read-only scan** — shared file/dir/entry/depth/read/deadline/finding budgets; incremental `opendir`; no symlink following; default cache/build excludes; `.gitignore` / `.mc0deignore` subset.
- **Sensitive files still inspected** — `.env`, private-key and credential-named files are scanned even when gitignored unless explicitly `--exclude`d (exclusions are disclosed).
- **Privacy-first findings** — never prints, masks, hashes, or encodes secret values; relative paths / opaque file IDs only; same model on terminal, JSON, CSV, TXT, HTML.
- **Safe exports** — exclusive create only; existing destinations never replaced. Incomplete scans require `--allow-partial-export`.
- **Zero runtime dependencies** — single-file CommonJS CLI; MIT licensed.

## Install / run
From this folder (source ZIP):

```bash
node mc0de-secret-guard.cjs
node mc0de-secret-guard.cjs .
node mc0de-secret-guard.cjs quick ./my-project
node mc0de-secret-guard.cjs full . --format html --output ./mc0de-secret-guard-report.html
node mc0de-secret-guard.cjs release . --json
```

Install from npm:

```bash
npx mc0de-secret-guard full .
npm install -g mc0de-secret-guard
```

## Interactive menu
`1` Quick · `2` Full · `3` Release · `4` Help · `5` Exit

Non-TTY sessions never prompt; default is Full scan of the current directory when mode/path are omitted as documented for CLI use.

## Options
`--format` `--output` `--json` `--quiet` `--no-color` `--include` `--exclude` `--include-generated` `--no-gitignore` `--max-files` `--max-depth` `--max-file-size` `--max-total-read` `--timeout` `--fail-on` `--allow-partial-export` `--help` `--version`

`--format` requires `--output`. `--json` means JSON-only stdout (diagnostics on stderr). Unknown flags including `--overwrite` exit 1. Honors `NO_COLOR`.

### Defaults
max files 50,000 · max dirs 20,000 · max entries 100,000 · depth 30 · per-file read 2 MiB · total read 100 MiB · deadline 120s · max findings 10,000 · fail-on `medium`.

### Precedence
Default mode **full**, default path `.`. Positional `quick|full|release` sets mode. `--exclude` and default directory excludes apply before analysis; `--include` filters kept files. Explicit `--exclude` wins over force-inspect of sensitive names and is disclosed. `--include-generated` re-includes trees such as `node_modules` / `dist`; never follows symlinks or special files.

### Ignore semantics
Respects root `.gitignore` and `.mc0deignore` by default (`--no-gitignore` disables). Documented subset: comments, negation (`!`), directory suffix (`/`), leading-slash anchoring, `*` / `?` / `**`. Not a full Git pathspec. Nested per-directory ignore files beyond root are not applied in this version. “Ignored” does not mean “untracked.”

## Exit codes
- **0** — complete; no findings at/above `--fail-on`
- **1** — invalid arguments, fatal error, or export failure
- **2** — findings at/above threshold, or **incomplete** scan (`--fail-on none` still yields 2 when incomplete)
- **130** — interrupted (Ctrl+C); no partial export is written

## Report formats
`--format html|json|csv|txt` with `--output`. Existing destinations are never replaced; message: `File exists: choose another filename or delete it yourself.` Symlink export targets that already exist are refused the same way. Incomplete scans require `--allow-partial-export` for file writes (JSON stdout may still describe incomplete status). HTML is self-contained (no CDN), filterable/searchable, and escapes all contexts.

## Severity & confidence
`HIGH` · `MEDIUM` · `LOW` · `INFO` — with `high` / `medium` / `low` confidence. AWS access key **identifiers** alone are INFO (not treated as secrets). Stripe **publishable** keys (`pk_`) are not flagged. Public certificates / public SSH keys are not private keys. JWT shape alone is not proof of a usable credential; payloads are never decoded.

## Privacy
- Never prints, masks, hashes, or encodes secret values anywhere (terminal, stderr, JSON, CSV, TXT, HTML).
- No absolute paths, usernames, raw argv, or stack traces in outputs.
- When a filename itself looks like a credential, an opaque file ID is used.
- Findings are potential exposures; rotate/revoke through the provider and remove values from source — deleting a file alone is insufficient. Never upload secrets for verification.

## Known limitations
- Pattern coverage is finite (registry v1.0.0); not exhaustive across all providers.
- No Git history, archive, remote, dependency, or live validation scanning.
- No automatic remediation. No network, telemetry, subprocesses, or project execution.
- UTF-8 (optional BOM) only; other encodings unsupported.
- Intermediate-symlink TOCTOU between lstat and open is not fully eliminable.
- Entropy heuristics (full/release) can false-positive; hashes/UUIDs/placeholders are suppressed when recognized.
- Does not claim independent verification or npm publication readiness.

## Requirements
Node.js 18+. Windows, macOS, and Linux.

## License
MIT — see `LICENSE.txt`. Free developer tools at [mc0de.com](https://mc0de.com/).

In Full and Release modes, contextual assignments include quoted JSON keys, indented YAML and passphrase keys. Lowercase labels separated by hyphens or underscores need at least four words and 16 characters to trigger this heuristic. Shorter values may be missed. These possible passphrases use SG-CTX-002 (MEDIUM, low confidence). Mixed-character assignments retain SG-CTX-001 (HIGH).

## Links

- Website: [mc0de.com](https://mc0de.com/)
- Source code: [github.com/ximoex/mc0de-secret-guard](https://github.com/ximoex/mc0de-secret-guard)
- npm: [npmjs.com/package/mc0de-secret-guard](https://www.npmjs.com/package/mc0de-secret-guard)

© 2026 mC0de. Released under the MIT License.
