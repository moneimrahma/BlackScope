# Optional development checks for Linux x86-64

Run from a trusted BlackScope checkout on a disposable Ubuntu 24.04 runner with Python 3.12, Git, curl, glibc, libgcc, util-linux and permitted unprivileged user/network namespaces. No installation, credentials, remote actions, upload, runtime dependency or vendor account. Do not run unreviewed PR scripts with privileges. Do not use private authorizations, reports or real targets.

Stage only the two upstream archives outside the checkout, then run the reviewed helper (adjust its path if needed):

```sh
set -eu
umask 077
tools="$(mktemp -d)"
trap 'rm -rf -- "$tools"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 90 \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  -o "$tools/gitleaks_8.30.1_linux_x64.tar.gz"
curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 90 \
  https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz \
  -o "$tools/zizmor-x86_64-unknown-linux-gnu.tar.gz"
python3.12 -I scripts/offline_checks.py "$tools"
```

For disconnected use, supply an already staged archive directory to the last command. The helper validates embedded archive and executable SHA-256 pins, copies only named binaries and committed HEAD blobs into temporary storage, rejects symlinks, submodules and repository Gitleaks overrides, and uses a clean environment and separate network namespaces for each tool. No scanner output beyond status. A nonzero result can mean a finding **or** infrastructure failure; investigate privately. Never fall back to networked scanning. Namespace isolation is not filesystem sandboxing. No history, uncommitted changes, ignored/untracked content, remote action metadata, or guarantee of comprehensive coverage. Gitleaks uses built-in patterns; zizmor explicitly targets the single checks workflow. Keep the existing workflow inventory gate and extend the scanner when that inventory changes.

If the helper says that network namespaces are not allowed, an administrator must permit them; Ubuntu 24.04 desktops and servers block them by default. CI allows them on its throwaway runner and runs the same helper on every change. Run it yourself only on a reviewed committed head. The two subprocess call sites in this helper use fixed system executables and no shell, with scanner binaries verified by hash. Ruff S603 exceptions cover this helper and the separate [rehearsal supervisor](rehearsal.md).

## Third-party notes

Release metadata and source checked 2026-12-20 UTC. All four official projects were unarchived with December pushes. Tags below are the latest stable releases returned during review, not floating selectors. Recheck upstream changes, advisories, distribution and hashes before updates. GitHub release digests over TLS establish byte consistency, **not** independent publisher attestation or reproducible builds. Do not redistribute tools or bundled components without reviewing their notices and obligations.

* [Gitleaks CLI 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1), March 21, [MIT](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE), Zachary Rice. Retain copyright and license in substantial copies. Static Linux x64 binary; not the separate Action. Reviewed `cmd/root.go`, `cmd/directory.go`, README; archive SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` matched GitHub digest and release checksum list.
* [zizmor 1.33.1](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1), November 22, [MIT](https://github.com/zizmorcore/zizmor/blob/v1.33.1/LICENSE), William Woodruff. Retain copyright and license in substantial copies. GNU Linux x86-64 binary; reviewed `crates/zizmor/src/main.rs`, README and local CLI flags. Archive SHA-256 `3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43` matched GitHub digest. Credential logging advisory GHSA-f42p-wjw5-97qh affected 1.27.0, patched 1.28.0; still no tokens or debug logging.
* **Deferred** [Semgrep CE 1.190.0](https://github.com/semgrep/semgrep/releases/tag/v1.190.0), December 17, [LGPL-2.1](https://github.com/semgrep/semgrep/blob/v1.190.0/LICENSE). PyPI metadata links to upstream, Python >=3.10, 29 dependency declarations. `cli/src/semgrep/metrics.py` supports AUTO; require reviewed offline local rules, metrics/version checks disabled, isolated execution and full dependency verification first. Separate proprietary features and registry rules not approved; review notices, corresponding source and relinking rights before any redistribution.
* **Deferred** [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0), December 1, [Apache-2.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE). Linux release packages with Sigstore bundles; `pkg/flag/db_flags.go` supports skipping updates, not a substitute for verified current offline DBs. Review provenance independently given [prior ecosystem compromise](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23); no claim this release is affected. No runtime dependencies or container here to justify the added trust surface. Preserve license, applicable notices, change markings on redistribution.
