**English** · [Français](CONTRIBUTING.fr.md)

# Contributing to HUA Proof

Thank you for taking the time. HUA Proof is a security library: a small change can weaken a check without any visible effect. The rules below exist for that reason.

## Before you write code

- **A security defect is never reported in a public issue.** Write to contact@huaproof.org; see [SECURITY.md](SECURITY.md).
- For anything else, open an issue first and describe what you want to change and why. A change that was discussed is reviewed faster.

## What every change must have

1. **A test that fails before the change and passes after it.** A refusal that no test has ever seen fail is not accepted.
2. **The whole suite green**, from the `library` folder: `npm ci --ignore-scripts`, then `npm test` and `npm run check:types`.
3. **Both languages.** Every guide exists in English (`NAME.md`, the reference) and in French (`NAME.fr.md`). A change to one is made in the other.
4. **No weakened check.** A change never removes a refusal, loosens a test or lowers what a guide promises in order to pass.
5. **The five native ports stay in step.** A change to the shared vectors (`library/vectors`) is replayed by each port, then `npm run conformance`.

## What is not accepted

- A new cryptographic primitive or a home-made variant of one. The library only assembles standard ones (Ed25519, ML-DSA-65, the RFC 10073 composite signature).
- A new dependency without a reason written in the pull request; every dependency is pinned to an exact version.
- Private data, keys, real device identifiers or absolute paths of a machine in any file.

## Licence of contributions

The project is under the Apache License 2.0. By submitting a contribution you agree that it is distributed under that licence (section 5 of the [LICENSE](LICENSE)).
