from packagesentinel.registry.npm import semver_key


def test_semver_prerelease_numeric_ordering():
    versions = ["1.0.0", "1.0.0-rc.1", "1.0.0-beta.11", "1.0.0-beta.2", "1.0.0-alpha"]
    assert sorted(versions, key=semver_key) == [
        "1.0.0-alpha", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"
    ]


def test_semver_build_metadata_does_not_change_precedence():
    assert semver_key("1.2.3+build.1") == semver_key("1.2.3+build.9")


def test_semver_rejects_invalid_leading_zero_prerelease_number():
    assert semver_key("1.2.3-beta.01")[0] == -1
