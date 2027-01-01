# Build sizes (measured 1 Jan 2027, Linux x86_64)
| Artifact | Size | Status |
|---|---|---|
| Linux executable dist/PackageSentinel | 88 MB | built + smoke-tested |
| PackageSentinel-x86_64.AppImage | 88 MB | built + --help tested |
| packagesentinel_0.3.3_amd64.deb | 87 MB | built |
| Python wheel | ~0.3 MB | built earlier (v0.3.2) |
| Windows PackageSentinel.exe | — | NOT BUILT (no Windows host) |
Size driver: scikit-learn/numpy (ML). Excluding ML would shrink greatly
but remove advertised ML features, so it stays.
