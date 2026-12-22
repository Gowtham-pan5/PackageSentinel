from packagesentinel.analysis.archive import read_archive_text
from packagesentinel.analysis.static_analyzer import analyze_files
from packagesentinel.analysis.diff import compare_findings, dependency_diff


def analyze_release_archive(path: str, ecosystem: str):
    files, warnings = read_archive_text(path)
    findings, stats = analyze_files(files, ecosystem)
    return files, findings, stats, warnings


def compare_release_findings(previous_findings, candidate_findings):
    return compare_findings(previous_findings, candidate_findings)


__all__ = ["analyze_release_archive", "compare_release_findings", "dependency_diff"]
