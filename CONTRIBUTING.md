# Contributing

Thanks for your interest in the Omni Presence SDK. This document describes how
to set up the repository and land a change.

## Getting started

Requirements: **Node.js ≥ 20** and **pnpm ≥ 9**.

```bash
git clone https://github.com/KU-KUmber/omni-presence-sdk.git
cd omni-presence-sdk
pnpm install
pnpm build
```

## Development loop

```bash
pnpm typecheck   # strict TypeScript across the monorepo
pnpm lint        # ESLint (flat config)
pnpm test        # Vitest, all packages
pnpm test:watch  # watch mode
pnpm build       # tsup (ESM + CJS + .d.ts)
pnpm format      # Prettier
```

## Adding a provider

1. Create `packages/provider-<name>` with a `package.json`, `tsconfig.json`,
   `tsup.config.ts`, `src/` and `test/`.
2. Implement the `PresenceProvider` interface from `@omni-presence/core`.
3. Register the package in `pnpm-workspace.yaml` (the `packages/*` glob already
   covers it) and add it to the `vitest.config.ts` alias map.
4. Keep the provider **independent**: never import platform/hardware code into
   `core`. Hardware access belongs to the provider package.

## Style guide

- **TypeScript**, strict mode, with `verbatimModuleSyntax`.
- **JSDoc** on all public APIs (English).
- **Conventional Commits** for commit messages:
  `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`.
- Formatting and linting are enforced by CI; run `pnpm format` before pushing.

## Pull requests

- Open a PR against `main`.
- Add or update unit tests for any behavioral change.
- Ensure `pnpm lint`, `pnpm typecheck`, `pnpm test` and `pnpm build` pass.

## Code of conduct

All participants are expected to follow the
[Contributor Covenant](./CODE_OF_CONDUCT.md).
