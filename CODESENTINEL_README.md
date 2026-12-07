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

## Advanced security and delivery capabilities

The advanced edition adds five repository-level capabilities:

1. **Secret detection** scans text files for common credential formats (AWS access keys, GitHub tokens, OpenAI-style keys, private-key markers and credential assignments). Values are redacted in output. This is pattern-based and can produce false positives or miss unknown formats. Rotate a credential if a finding is confirmed.
2. **SBOM inventory** parses supported `requirements.txt`, `package.json`, `pyproject.toml` and `pom.xml` manifests. Export is provided in CycloneDX 1.5 JSON shape. The current parser does not resolve transitive dependencies or verify CVEs.
3. **SARIF export** produces SARIF 2.1.0 results for the original static findings and secret findings. Download it from the report's export actions for compatible code-scanning workflows.
4. **CI quality gate** evaluates minimum score and maximum critical/high finding thresholds. A starter GitHub Actions workflow is included at `.github/workflows/codesentinel.yml`; `scripts/codesentinel_gate.py` runs the local static gate and exits non-zero when policy fails. Adjust thresholds in the workflow to match your team policy.
5. **API attack-surface map** detects common Python route decorators and Java Spring mapping annotations. It flags routes where nearby code contains no recognizable authentication-related signal. This is a review hint, not proof that a route is public or protected.

### CI quality gate locally

```bash
python scripts/codesentinel_gate.py . --min-score 70 --max-critical 0 --max-high 0
```

The scan is static and does not execute code from uploaded repositories. Quality scores and potential scores are heuristic indicators, not certifications. Run tests, dependency vulnerability checks and manual security review as part of a production release process.
