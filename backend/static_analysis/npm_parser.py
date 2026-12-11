"""Parse an npm release: package.json lifecycle scripts, deps, source files."""
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")


def parse_release(release: dict) -> dict:
    # TODO: download + unpack tarball, read package.json
    return {"hooks": {}, "dependencies": {}, "files": {}}
