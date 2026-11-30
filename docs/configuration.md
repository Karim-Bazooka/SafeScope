# Accepting known findings and comparing with a baseline

Sometimes a team decides not to fix a finding yet: a Content-Security-Policy
that needs a front-end refactor first, a legacy cookie that a third-party
system depends on. Without a way to record that decision, the choice is
between a pipeline that is always red and turning `--fail-on` off. Both hide
the next real problem.

SafeScope offers two tools for this. Both only change what `--fail-on` looks
at. **The score, the grade and the list of issues stay honest.** An accepted
finding is still a problem on the site, so it is still shown and still
counted.

| | `safescope.toml` | `--baseline last.json` |
|---|---|---|
| Use it for | individual decisions, with a reason | adopting SafeScope on an existing site |
| Granularity | one finding ID at a time | everything the last scan found |
| Expires | optionally, on a date you choose | when you refresh the baseline file |

## `safescope.toml`

```toml
# safescope.toml (commit it next to your code)
[accept]
# short form: the value is the reason
"headers.csp.missing" = "Needs the front-end refactor, tracked in JIRA-123"

# long form: a reason and an expiry date (a TOML date, without quotes)
"cookies.PHPSESSID.flags" = { reason = "legacy admin panel, replaced in Q1", expires = 2027-03-01 }
```

- Keys are finding IDs. Find them in the [check catalogue](checks.md) or in
  `safescope scan example.com -f json`. Cookie findings include the cookie
  name and keep its case, for example `cookies.PHPSESSID.flags`.
- A reason is required, so the next person knows why the finding was accepted.
- After the `expires` date the acceptance lapses: SafeScope prints a warning
  and the finding counts for `--fail-on` again. The date itself is still
  valid; the acceptance ends the day after.

### How SafeScope finds the file

| You run | Config used |
|---|---|
| `safescope scan …` | `./safescope.toml` if it exists, otherwise none |
| `safescope scan … --config path/to/file.toml` | that file (it must exist) |
| `safescope scan … --no-config` | none, even if `./safescope.toml` exists |

Without a config file, SafeScope behaves exactly as before. The
GitHub Action (see "Use it in CI" in the [README](../README.md)) runs in your checked-out
repository, so a `safescope.toml` at the repository root is used
automatically.

A file that cannot be used stops the scan with a clear message and exit code
`2`: invalid TOML, an unknown section or key, an ID that is not a finding ID,
a missing reason, or a quoted date.

### Python 3.10

Python 3.11 and newer read TOML with the standard library. On Python 3.10
SafeScope stays dependency-free, so install the optional extra to use a
config file:

```bash
pip install "safescope-scanner[toml]"
```

## `--baseline`

Save a scan once, then gate only on what is new:

```bash
safescope scan https://staging.example.com -f json -o safescope-baseline.json
# later, in CI:
safescope scan https://staging.example.com --baseline safescope-baseline.json --fail-on medium
```

- A finding that was already in the baseline, with the same or a higher
  severity, is marked `accepted` with the reason `unchanged since baseline`.
- A finding that is new, or whose severity went **up**, counts for `--fail-on`.
- Targets are matched by URL (case and a trailing `/` are ignored). A target
  that is not in the baseline file is compared with nothing, so every issue
  counts as new, and the console says so.
- Multi-target JSON reports work as baselines too.
- The console summary shows how many issues are new or worse.

`safescope.toml` is applied first, so a finding keeps its written reason even
when it is also in the baseline.

## How accepted findings look in each report

| Format | What you see |
|---|---|
| console | `[accepted]` after the severity, the reason below it, and a count in the summary |
| markdown | `medium (accepted: reason)` in the severity column |
| HTML | an `accepted` tag and the reason in the details |
| JSON | `"accepted": "reason"` on the finding (empty string when not accepted), plus `metadata.accepted`, `metadata.expired_acceptances` and `metadata.baseline` |
| SARIF | a standard `suppressions` entry with the reason, which GitHub code scanning shows as dismissed |
