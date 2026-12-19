# Contributing & release process

1. `npm test` must pass (zero dependencies; Node 20/22/24 in CI).
2. Keep the core dependency-free: Web-standard APIs only in `src/` (`crypto.subtle`, `fetch`, `Response`, `URL`); Node built-ins only in `bin/` and `src/proxy.js` / `src/adapters.js` Node helpers.
3. Any new policy knob needs: code, a test, and a row in `docs/policy.md`.

## Releasing a new version to GitHub

Every version is published to GitHub as a tag + Release (this is how the project is "continuously updated to GitHub"):

```bash
# 1. update files & CHANGELOG.md (move Unreleased → X.Y.Z with date)
# 2. bump package.json "version"
npm test
git add -A && git commit -m "release: vX.Y.Z"
git tag -a vX.Y.Z -m "adaptive-pow-gate vX.Y.Z"
git push origin main --follow-tags
# release notes = the vX.Y.Z section of CHANGELOG.md (POSIX sh, no bash process substitution)
awk '/^## /{ if ($0 ~ /vX.Y.Z/) { print; show=1; next } else if (show) exit } show' CHANGELOG.md > release-notes.md
gh release create vX.Y.Z --title "vX.Y.Z" --notes-file release-notes.md
rm -f release-notes.md
```

- Semver: patch = fixes, minor = backward-compatible features/knobs, major = breaking API/policy/cookie changes.
- GitHub Releases are the install source: `npm install github:DailyRhapsody/adaptive-pow-gate#vX.Y.Z`.
- Do not rewrite published tags.
