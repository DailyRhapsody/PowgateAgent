# Contributing & release process

1. Python: `PYTHONPATH=python python3 -m unittest discover -s python/tests -v` must pass (standard library only, Python 3.9+).
2. Rust: `cd rust && cargo test` must pass (stable toolchain).
3. Keep the Python core dependency-free (stdlib only). Keep the Rust proxy's upstream support plain HTTP (TLS terminates in front).
4. JavaScript must stay limited to `python/powgate/solver.js` — the browser-side PoW solver embedded into the challenge page. Do not add server-side JS back.
5. Any new policy knob needs: code in Python (and Rust if applicable), a test, and a row in `README.md` / `docs/agent.md`.

## Releasing a new version to GitHub

Every version is published to GitHub as a tag + Release:

```bash
# 1. update files & CHANGELOG.md (move Unreleased → X.Y.Z with date)
# 2. bump python/setup.py version and rust/Cargo.toml version
PYTHONPATH=python python3 -m unittest discover -s python/tests
(cd rust && cargo test)
git add -A && git commit -m "release: vX.Y.Z"
git tag -a vX.Y.Z -m "powgate vX.Y.Z"
git push origin main --follow-tags
# release notes = the vX.Y.Z section of CHANGELOG.md
awk '/^## /{ if ($0 ~ /vX.Y.Z/) { print; show=1; next } else if (show) exit } show' CHANGELOG.md > release-notes.md
gh release create vX.Y.Z --title "vX.Y.Z" --notes-file release-notes.md
rm -f release-notes.md
```

- Semver: patch = fixes, minor = backward-compatible features/knobs, major = breaking API/policy/cookie/audit changes (v2.0.0 removed the Node implementation).
- Do not rewrite published tags. The Node/JS implementation last shipped as `v1.4.0` and remains in that tag's history.
