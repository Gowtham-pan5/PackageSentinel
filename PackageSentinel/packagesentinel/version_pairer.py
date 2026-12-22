from packagesentinel.registry.base import ReleasePair


def pair_releases(pair: ReleasePair) -> ReleasePair:
    """Validate that the registry adapter returned a candidate and an older predecessor if available."""
    if not pair.candidate.version or not pair.candidate.url:
        raise ValueError("Candidate release is missing a version or archive URL")
    if pair.previous and pair.previous.version == pair.candidate.version:
        raise ValueError("Candidate and predecessor versions must differ")
    # The predecessor's security label deliberately remains unknown unless supported by external evidence.
    pair.previous_label = "unknown"
    return pair
