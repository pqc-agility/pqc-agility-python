# Contributing to PQC Agility for Python

Thank you for your interest. PQC Agility is a personal open-source project, maintained alongside a full-time job: issues and pull requests are read and answered as time allows, without a promised response time.

## Ways to help

* **Try it and tell us how it went:** open a *Try-out feedback* issue. Problems you hit are as useful as code.
* **Report a bug:** use the *Bug report* form, with the version, the steps, and what you expected.
* **Suggest a change:** use the *Feature request* form. For anything larger than a small fix, open an issue first, so the design is agreed before you write code. Library behaviour follows the [specification](https://github.com/pqc-agility/spec): a change in behaviour starts there.
* **Ask a question:** [Discussions](https://github.com/pqc-agility/spec/discussions), for every language and the website.
* **Security problems:** never in a public issue, pull request or discussion. See [SECURITY.md](SECURITY.md).

## Pull requests

* One topic per pull request, with tests. A test for a fix fails without the fix.
* Follow the [engineering standards](https://github.com/pqc-agility/spec/blob/main/docs/engineering-standards.md) and the [conventions](https://github.com/pqc-agility/spec/blob/main/docs/conventions.md). What may change, and how changes are announced, is in [stability and versioning](https://github.com/pqc-agility/spec/blob/main/docs/stability-and-versioning.md).
* Add an entry to `CHANGELOG.md` under *Unreleased* when behaviour, an API, configuration or the schema changes, saying what users check when they update. Mark a change that breaks code **Breaking**.
* No secrets, real keys or real personal data in code, tests, logs or issues.
* New dependencies are discussed in an issue first. Each one is pinned, and at least two weeks old when added.
* Changes written with AI tools are welcome. You are responsible for them as for any other change: read them, test them, and sign them off.

## Checks before you open a pull request

Build and test as in the README's *Building and testing* section. Tests that need PostgreSQL, OpenBao or the Secrets Manager emulator are skipped unless their environment variables are set; CI runs them.

## Developer Certificate of Origin

Sign off every commit (`git commit -s`). This adds a `Signed-off-by: Your Name <email>` line, and with it you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change, or have the right to submit it, under the project's licence.

## Licence

Contributions are accepted under the repository's licence, Apache-2.0 (see [LICENSE](LICENSE)).

## Conduct

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
