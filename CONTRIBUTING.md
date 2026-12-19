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
gh release create vX.Y.Z --title "vX.Y.Z" --notes-file <(awk '/## X.Y.Z/{flag=1} flag' CHANGELOG.md)
```

- Semver: patch = fixes, minor = backward-compatible features/knobs, major = breaking API/policy/cookie changes.
- GitHub Releases are the install source: `npm install github:DailyRhapsody/adaptive-pow-gate#vX.Y.Z`.
- Do not rewrite published tags.
