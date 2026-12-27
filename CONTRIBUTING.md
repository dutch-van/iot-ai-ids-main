# Contributing to IoT AI IDS

This document defines the collaboration and engineering workflow for the AI-Based IoT Intrusion Detection System (IoT AI IDS). All contributions must follow the guidelines below.

## Branch Strategy

| Branch | Purpose |
|--------|---------|
| `main` | Stable, production-ready code. Always deployable. |
| `develop` | Integration branch for feature merges and ongoing work. |
| `feature/*` | Short-lived branches for individual features or fixes (e.g., `feature/mqtt-ingestion`, `feature/dashboard-skeleton`). |

### Rules

1. **Direct pushes to `main` are prohibited.** All changes to `main` must go through a pull request.
2. All feature work must be developed on a `feature/*` branch created from `develop`.
3. Feature branches must be merged into `develop` via pull request after review.
4. `develop` is merged into `main` only when a stable, tested release is ready.

## Pull Request Requirements

Every pull request must:

- Have a clear, descriptive title.
- Reference the related issue using keywords (e.g., `Closes #12`, `Fixes #34`).
- Include a summary of what changed and why.
- Pass all automated tests (`pytest`) before review.
- Be reviewed and approved by at least one team member other than the author.

## Code Review

- Reviewers must check for correctness, readability, performance, and security.
- Reviewers should verify that the change does not introduce secrets, credentials, datasets, or model binaries into Git.
- Authors must address all review comments before merging.

## Testing

- All new features and bug fixes must include relevant unit or integration tests.
- Tests must pass locally and in CI before a pull request is approved.
- Testing evidence (test output, coverage, or screenshots) must be attached to the pull request or referenced issue.

## Commit Messages

- Use clear, imperative-mood subject lines (50 characters or fewer).
- Example: `Add MQTT flow extraction module`
- Include a body when the change is non-trivial, explaining motivation and context.
- Reference issues in commit messages when applicable (e.g., `Refs #15`).

## What Must NOT Be Committed to Git

The following must **never** be committed to this repository:

- **Secrets or credentials**: API keys, passwords, tokens, `.env` files with real values.
- **Datasets**: Raw or processed data files (e.g., CSV, PCAP). Use `data/raw/` and `data/processed/` locally only; these directories are `.gitignore`d.
- **Model binaries**: Trained model files (e.g., `.pkl`, `.h5`, `.joblib`). Use model registries or artifact stores instead.
- **Large files**: Any file that would significantly bloat the repository.

Use `.env.example` to document required environment variables without exposing values.

## Questions?

Open an issue or contact the project lead for clarification before starting work.
