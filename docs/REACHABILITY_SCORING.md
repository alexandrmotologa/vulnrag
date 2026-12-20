# Reachability scoring

`vulnrag` separates scanner severity from production risk by multiplying a weighted CVSS and EPSS risk score by a static exposure weight.

## Formula

For each finding `f`:

- `cvss_norm = clamp(cvss_score / 10.0, 0.0, 1.0)`
- `epss_norm = clamp(sqrt(epss_score), 0.0, 1.0)`
- `exposure_weight` (`E_f`):
  - `1.00`: Direct runtime dependency imported in supplied source code, exposed via a `Dockerfile` `FROM`/`EXPOSE` definition, or linked to an open Terraform ingress rule (`0.0.0.0/0` or `::/0`) or unencrypted public resource.
  - `0.65`: Transitive runtime dependency, direct dependency with no provided source files to disprove reachability, or infrastructure finding with restricted network scope.
  - `0.25`: Dev/test-only dependency (`devDependencies`, `pytest`, `ruff`, `eslint`, `vitest`, `jest`, `mypy`, `black`, or `requirements-dev.txt`) or an unreferenced build-stage package.
  - `0.00`: Installed version is already greater than or equal to the verified fixed version under PEP 440 / SemVer comparison (`already_fixed`).

The composite score (`0.0` to `100.0`) is:

```text
PriorityScore(f) = round((0.45 * cvss_norm + 0.55 * epss_norm) * exposure_weight * 100, 1)
```

## Triage buckets

- `immediate_patch`: `PriorityScore >= 70.0`, or `CVSS >= 9.0` with `exposure_weight == 1.00` and `EPSS >= 0.25`.
- `scheduled_upgrade`: `40.0 <= PriorityScore < 70.0`.
- `suppressed_noise`: `PriorityScore < 40.0` (retains full reachability evidence in the audit ledger so reviewers can verify suppression decisions).

## Version comparison rules

String comparison misclassifies versions such as `2.10.0` vs `2.9.0`. `vulnrag` compares Python versions with `packaging.version.Version` (PEP 440) and compares npm, Go, and container package versions with a normalized SemVer parser (falling back to numeric segment comparison for Alpine/Debian revisions when needed).
