# Security policy

FinGuard is an independent, educational project. It protects a fictional
company (PayFlow Europe) and uses only synthetic data.

## Reporting a vulnerability

If you find a security problem in FinGuard's own code, please open a private
security advisory on GitHub (Security tab → "Report a vulnerability") instead
of a public issue. Please include steps to reproduce.

## Scope

- In scope: the code in this repository.
- Out of scope: any real company, real payment system or real user data.
  FinGuard must never be pointed at systems you do not own.

## Deliberately vulnerable code

From V1 week 3, the PayFlow lab contains one intentionally vulnerable endpoint
for practice. It is off by default (`LAB_VULNERABLE=0`), refuses to start in
production mode, and must never be deployed publicly. Reports about that
endpoint are expected behaviour, not vulnerabilities.

## Security checks on every push

- Ruff (lint) and Bandit (security lint)
- pip-audit (known-vulnerable dependencies)
- Gitleaks (secrets in git history)
- pytest
