# Changelog

## 0.1.6

- Completed high-risk findings in CLI and MCP reports now link to the optional Irth Labs App Health Check. Free reports include local recheck guidance.
- A confirmed untracked secret-bearing .env can be previewed for an exact .gitignore edit. The optional US$19 Quick Fix authorizes that edit on the same computer and verifies it locally.

## 0.1.5

- A completed scan now keeps its score when the last directory entry exactly meets the entry limit. Scans with additional entries still report partial coverage.
- The MCP server resolves the project directory before enforcing its drive-root and home-directory restriction. Unavailable paths return a tool error.

## 0.1.4

- Clarifies Caelo as a local developer security scanner for AI-built products.
- Aligns package, MCP and client descriptions. Checks and findings are unchanged.

## 0.1.3

- File, directory, entry, elapsed-work and retained project-text budgets produce explicit partial coverage. Incomplete scans withhold the score, grade and badge invitation.
- JSON reports carry schema version 1, completion status and safe coverage-gap counts. Exit 2 also covers incomplete scans. Known MCPB, VSIX and TGZ archives are intentional exclusions.
- Secret masking reveals the character count without a secret-derived prefix or suffix.
- Repository discovery stops at the selected folder. Linked worktree metadata requires a verified pointer back to that folder.
- Pre-commit execution pins the reviewed release. Manual container builds use separate tags, and only a matching stable published release promotes latest. The container uses a digest-pinned Node 24 base.

Security fixes. A repository being scanned is untrusted input; before this release a crafted one could
stall Caelo or write its own text into the report. Upgrade if you run Caelo on code you did not write
(pull requests, CI, an AI agent's MCP tool).

- A `.gitignore` line with many `*` could make the scan hang (exponential regex backtracking). Ignore
  lines are now matched with a linear glob matcher.
- A file of repeated `eyJ` made the JWT check quadratic (20 s at 160 KB). The pattern is now linear.
- Four more inputs took minutes or did not finish, each from a single file under the 1.5 MB size limit:
  a `.sql` file of unclosed `/*` comments, a policy with a very long `to` role list, a Firebase rules
  file with thousands of `allow` lines, and any file with tens of thousands of findings (line numbers
  were counted from the top of the file for each one). All four are now linear.
- One file with about 125,000 findings ended the scan with `internal error: Maximum call stack size
  exceeded` (exit code 2) and no report. It is now scanned like any other file.
- Memory: Caelo kept the text of every file until the end of the scan (about 1 GB for 700 files of
  1.4 MB). It now keeps only env and SQL files, which the project-level checks need, so memory follows
  the largest file instead of the size of the folder.
- Env checks now respect anchored and nested ignore rules and ignored folders. A copied worktree
  whose git directory is missing is reported with cautious wording. Oversized ignore files and
  excessive rule comparisons are bounded rather than allowing a scan to stall.
- File paths, matched lines and the `ref` inside a Supabase JWT were printed as they were, so a crafted
  repository could add lines such as "No findings" to the report or send escape codes to the terminal.
  Control, bidirectional and zero-width characters are now shown as visible escapes in every output mode.
- MCP: the tool result begins with a notice that paths and values are data, not instructions. The tool
  refuses a drive root or a home folder.
- `package.json` now has `repository`, `bugs` and `author`.

## 0.1.2

Fewer false positives, git-aware env checks, `--json`, honest output.
