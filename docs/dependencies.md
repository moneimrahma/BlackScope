# Packages with known advisories

BlackScope reads the exact package versions in lock files and compares them with
published advisories that you keep on your computer. Nothing is installed or resolved,
and no list of your packages is sent anywhere.

## Get the advisories first

```sh
blackscope advisories show
blackscope advisories update npm --confirm-download https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
```

`show` prints the address for each package index. Each file is the whole public export of
[OSV](https://osv.dev) for one index, the same for everybody. BlackScope keeps a short
copy with IDs, ratings and versions in `~/.blackscope/advisories` and deletes the rest.

| Index | Download on 2026-12-22 | Kept copy |
| --- | --- | --- |
| npm | 226 MB | 22 MB |
| PyPI | 39 MB | 2 MB |
| Go | 13 MB | 1 MB |
| Maven | 11 MB | 1 MB |

Without a direct connection, bring the same file yourself: `blackscope advisories update
npm --file all.zip`. `check` never downloads advisories. An advisory that is newer than
your copy is not found, so repeat the update from time to time. The report names
the day of the newest advisory you keep. Without a copy, the lock file is listed as not
compared and the scan as not complete.

## What it reads

| Packages | Files |
| --- | --- |
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (both forms), `bun.lock` |
| PyPI | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml`, and lines with `==` in requirements files |
| Go | `go.mod`, and `go.sum` for projects before Go 1.17 |
| Maven | `gradle.lockfile`, and `lockfile.json` of the Maven Lockfile plugin. Without that, the versions that `pom.xml` names itself |

A manifest that asks for packages without a lock file, a damaged lock file and the binary
`bun.lockb` are listed as not fully read. `bun install --save-text-lockfile` writes a
readable one. So is a lock file beyond the limits: 500,000 packages for the whole project,
and five million version ranges for each index. Small files are compared first.

From `pom.xml`, BlackScope takes a version that stands at the dependency, in a property
or in `dependencyManagement`, in the same file or in a parent `pom.xml` of the project.
Versions from a parent or a list outside the project, ranges and everything that those
packages bring along are not known, so the file is still listed as not fully read.
Profiles count as in a build without `-P`. A version that depends on the Java version, the
system or another condition of a profile is not known either. A package that only such a
profile asks for is a question.

## What a result means

One result stands for one package version in one lock file, with all its advisories
together. It names the lowest version outside every known range and whether that is a
small update or a new main version. If the files show it, it also says that only
development needs the package, and whether the project asks for it itself. If not, it names
the package that the project asks for and that brings this one in. Update that one first:
it often allows only one version of the packages it needs.

- An advisory is about the package. Whether your code uses the weak part is not checked.
- It is a question, not a finding, if the project patches the package, if it came from Git
  or another address instead of the index, if the advisory databases disagree about the
  version, if only `go.sum` names it, or if the advisory gives versions that Go cannot
  compare.
- If a package has no name or version that can be compared, the lock file is listed as read
  in part. Packages in local folders are left out, because they are your own code. A packed
  file such as `vendor/name-1.0.tgz` is not.
- The version of Go itself is not compared: `go.mod` names the oldest one allowed, not the
  one in use.
- Requirements files and `pylock.toml` do not say who asks for a package.
- A few advisories name versions that have no order in their own index. Their ranges are
  left out, and only the versions they list count.

## Where the data comes from

Versions are ordered as npm, pip, Go and Maven 3.9 order them. OSV collects the data. For
these four indexes it comes mostly from the
[GitHub Advisory Database](https://github.com/github/advisory-database), the
[PyPI Advisory Database](https://github.com/pypa/advisory-database), the
[Go Vulnerability Database](https://github.com/golang/vulndb) (all CC-BY 4.0) and
[OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) (Apache 2.0).
[OSV lists every source with its license](https://google.github.io/osv.dev/data/), checked
2026-12-22. BlackScope ships none of it. Name the source if you pass a copy on.

If several databases describe one issue, GitHub's rating and ID are used. The ranges come
from GitHub too, and for Go from the entries that the Go team reviewed.
