# Linux install protection (v0.3.4)

Opt-in, PATH-shim based pre-install gate. NOT desktop-wide monitoring.

## Enable
```bash
./linux/install_protection.sh
export PATH="$HOME/.local/share/packagesentinel/shims:$PATH"  # add to shell rc yourself
command -v pip   # must print the shim path
```
Disable: `./linux/uninstall_protection.sh` + remove PATH entry.

## Supported (analysed before host install; hooks cannot run pre-decision)
| Tool | Commands | Specs |
|---|---|---|
| pip / pip3 | install | name, name==ver, name[extras]==ver, ranges (latest analysed), multiple |
| uv | pip install, add | same |
| poetry | add | same |
| npm | install / i / add | name, name@ver, @scope/name@ver, multiple |
| pnpm | add / install / i | same |
| yarn | add | same |

Verdicts: BLOCK -> exit 3, no install. REVIEW/INCOMPLETE -> exit 4, no
install unless PACKAGESENTINEL_ALLOW_REVIEW=1. All ALLOW -> real tool runs
with original argv. Analysis failure -> exit 2 (fail closed).

## Unsupported (blocked, exit 65, fail closed)
-r/--requirement, -e editable, local paths/tarballs, URLs, git+/VCS,
--index-url/-i/--extra-index-url/--registry/--find-links custom sources,
-g/--global, install with no named packages (lockfile/manifest install).

## Bypasses (not protected)
Absolute tool paths, `python -m pip`, sudo, corepack shims outside PATH,
shim dir not first on PATH, other interpreters/venvs' own pip binaries
invoked directly, apt/dnf system packages. Dashboard /health reports
install_protection status including these bypasses.
