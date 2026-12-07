# CodeSentinel

CodeSentinel is a local-first code intelligence application built on top of the supplied AI Code Reviewer project. The original `analyzer/scanner.py`, `analyzer/rules.py`, and original frontend/backend files are preserved. The new app is an additive layer in `codesentinel/` and `frontend/codesentinel/`.

## Run on Windows
1. Install Python 3.10+ and Git.
2. Double-click `run_codesentinel.bat`.
3. Open http://127.0.0.1:8000 in your browser.
4. Create an account. Scan history is scoped to the signed-in account.

The launcher creates `.venv`, installs the dependencies listed in `requirements-codesentinel.txt`, and starts the app.

## Optional integrations
- Copy `.env.example` to `.env`, then add your OpenAI API key. The app loads `.env` automatically. A GitHub token can enable authenticated GitHub API access for pull requests. Public repository cloning is supported. Never commit real keys.
- Without `OPENAI_API_KEY`, static analysis, scoring, recommendations, history, dependency-manifest inspection, and repository upload still work. The UI clearly reports that AI review is not configured.

## Included capabilities
- Account signup/login/logout with PBKDF2 password hashing and signed HTTP-only session cookie.
- ZIP upload and public GitHub repository scanning, reusing the original Python/Java static scanner.
- Per-account scan history and report retrieval.
- Heuristic code-quality score, potential score after recommended fixes, and quality dimensions.
- Improvement recommendations and JSON report export.
- Dependency manifest inventory and unpinned Python requirements checks (not a CVE database).
- GitHub pull-request diff review with optional OpenAI-powered insights.
- Duplicate-code detector: flags exact normalized repeated six-line blocks across Python/Java files.
- Complexity hotspots: ranks files by a lightweight decision-point count to guide refactoring.
- Test-readiness snapshot: detects recognizable Python/Java test files; it does not execute tests or calculate coverage.
- Repository engineering-hygiene checklist: checks for README, license, .gitignore, CI workflow, security policy, and contribution guide.
- Scan-to-scan comparison: compares the latest earlier scan for the same user and repository label, showing score and issue-count changes.

## Important limitations
- The original scanner currently supports Python and Java only and uses its existing rule set.
- Scores are transparent heuristic indicators, not formal quality grades or security certifications. The potential score is an estimate; apply fixes and rescan to obtain a new measured score.
- Dependency inspection does not verify known CVEs or package freshness. Duplicate detection, complexity, test-readiness, and hygiene checks are lightweight heuristics and should be reviewed by a developer.
- Pull request review is advisory. It does not approve, reject, or merge pull requests.
- For production deployment, configure a persistent random `CODESENTINEL_SECRET`, HTTPS, secure cookies, rate limiting, and a production database. The included setup is intended for local demonstration/development.

## Advanced security and delivery features

- **Secret & credential detection:** pattern-based detection for common AWS, GitHub, OpenAI-style keys, private-key markers and credential assignments. Matched values are redacted. Findings require manual verification; rotate any confirmed exposed credential.
- **SBOM export:** parses supported `requirements.txt`, `package.json`, `pyproject.toml` and `pom.xml` manifests and exports a CycloneDX 1.5 JSON inventory. It does not resolve transitive dependencies or verify CVEs.
- **SARIF 2.1.0 export:** exports static-rule and secret findings for compatible code-scanning tools.
- **CI/CD quality gate:** configurable minimum quality score and maximum critical/high finding thresholds. The included `.github/workflows/codesentinel.yml` runs `scripts/codesentinel_gate.py` on pushes and pull requests. Tune its thresholds to your policy.
- **API attack-surface map:** detects common Python route decorators and Java Spring mapping annotations and flags routes without a recognizable nearby auth-related signal. This is a review heuristic, not proof of missing authentication.

Run the local quality gate manually:

```bash
python scripts/codesentinel_gate.py . --min-score 70 --max-critical 0 --max-high 0
```

The scanner does not execute uploaded repository code. All new checks are static heuristics; run tests, dedicated dependency vulnerability checks and manual security review before production use.
