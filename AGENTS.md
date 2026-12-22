**English** · [Français](AGENTS.fr.md)

# For AI agents and coding assistants

## You have to use the library in a project

Read [library/AGENTS.md](library/AGENTS.md). The same page is shipped inside the npm package, at `node_modules/hua-proof/AGENTS.md`.

## You are asked to work on this repository

- The rules are in [CONTRIBUTING.md](CONTRIBUTING.md): a failing test before every fix, the whole suite green, nothing weakened to make a test pass.
- The suite runs from the `library` folder: `npm ci --ignore-scripts`, then `npm test` and `npm run check:types`.
- Every document exists in English and in French (`.fr.md`); the suite refuses a document without its twin.
- Commit messages and pull requests are written in English.
- A security problem is never reported in public: see [SECURITY.md](SECURITY.md).
