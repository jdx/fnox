---
description: "Set up a fnox development checkout, run checks, edit documentation, and prepare a contribution for review."
---

# Contributing

## Community Participation

Using AI to help write a Discussion, Issue, reply, or pull request is fine. Review it before you
post it, and disclose that AI contributed.

Bug reports, in Issues or Discussions, are only for problems you ran into while using fnox. Say what you were trying to do, what you ran, the relevant config, and what happened. Reports found by reading the source or by having an agent search the code will be closed.

Comment on someone else's report only if you hit it too and have something new. Otherwise, 👍 it.

## Contribution expectations

Contributions should solve a clear problem within fnox's scope. For a substantial change, discuss the direction first in [GitHub Discussions](https://github.com/jdx/fnox/discussions) or [Discord](https://discord.gg/UBa7pJUN7Z). Small, obvious fixes can go straight to a pull request.

## What to expect in review

CI must pass and automated review comments must be addressed before maintainer review. Explain the problem, the resulting behavior, and how you verified it.

fnox has a deliberate scope and design direction. A change may be declined because it does not fit, introduces too much complexity, or is not ready for review. Maintainer time is limited across many projects, so a rejection may be brief and detailed coaching may not be available.

## Development setup

Clone the repository, install its tools, and build the debug binary:

```sh
git clone https://github.com/jdx/fnox
cd fnox
mise install
mise run build
```

Use the repository's mise tasks so tool versions and the Cargo build wrapper are consistent.

## Checks

```sh
mise run test:cargo
mise run build
mise run test:bats -- test/init.bats
mise run lint
```

Build before running Bats tests; `test:bats` uses the existing binary. Use `mise run test` for both test suites and `mise run ci` for the full set of build, test, and lint tasks. Some provider tests require credentials or a local service; see the [test guide](https://github.com/jdx/fnox/blob/main/test/README.md).

Run `mise run lint-fix` to apply formatting fixes. Run tests appropriate to the behavior you changed.

## Documentation changes

```sh
aube install
aube run docs:dev
aube run docs:build
```

Review the affected page in a browser, including narrow layouts and both themes when changing styles. The production build checks internal links, anchors, and social metadata.

CLI pages are generated. Update their source help or the maintained examples, then regenerate them; see the [documentation contributor guide](https://github.com/jdx/fnox/blob/main/docs/README.md#generated-reference).

## Commit and pull request titles

Use Conventional Commits with a lowercase, imperative description:

- `fix(aws-sm): handle missing secrets`
- `docs: clarify installation steps`
- `feat(exec): add a command option`

Follow the [repository conventions](https://github.com/jdx/fnox/blob/main/AGENTS.md) for accepted types and scopes, MSRV, dependency changes, and AI assistance disclosure. Keep dependency updates focused and do not raise the MSRV to accommodate a dependency.
