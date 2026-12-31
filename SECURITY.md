# Security Policy

## Supported versions

Fixes, security fixes included, go into the next release; older betas get no fix releases. A security advisory names the affected versions and the version that fixes the problem, and advises upgrading. See [stability and versioning](https://github.com/pqc-agility/spec/blob/main/docs/stability-and-versioning.md).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue, pull request, or discussion for a suspected
vulnerability. Include the affected function, the commit, the impact, and steps or a minimal test
that reproduces it. Reports are acknowledged as soon as possible, normally within seven days.

Issues in the Rust core or the C ABI belong to
[`pqc-agility-rust`](https://github.com/pqc-agility/pqc-agility-rust/security); a report sent here
is forwarded.

## Scope

In scope: the Python package (`src/pqc_agility`): handling of plaintext and key material on the
Python side, the cffi declarations, configuration and error handling, and anything that lets a
caller bypass a check the C ABI performs.

Out of scope: test material (fixed test passwords, the development secret store), and deployments
that disable documented safeguards.

## Security practices

* The package loads one native library through cffi in ABI mode; the declarations are checked
  against the C header in CI.
* Test dependencies are pinned with hashes (`requirements-test.txt`).
* Python cannot wipe immutable objects: opened plaintext is returned as `bytes`, so keep its
  lifetime short. The library wipes its own copies, including parsed requests.
