import tarfile
from io import BytesIO

from packagesentinel.analysis.archive import read_archive_text


def test_tar_archive_text_reading_and_path_traversal_skip(tmp_path):
    archive_path = tmp_path / "sample.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tar:
        for name, data in [("package/good.py", b"print('ok')"), ("../outside.py", b"print('no')")]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, BytesIO(data))
    files, warnings = read_archive_text(str(archive_path))
    assert [item.path for item in files] == ["package/good.py"]
    assert any("Unsafe archive path" in warning for warning in warnings)
