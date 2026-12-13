from __future__ import annotations

import io
import os
import sys
import tarfile
import urllib.request
from pathlib import Path

import pytest

import jaraco.context


def _make_archive_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        info = tarfile.TarInfo('pkg/contents.txt')
        data = b'archive contents'
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture
def served_url(monkeypatch: pytest.MonkeyPatch) -> str:
    payload = _make_archive_bytes()
    monkeypatch.setattr(urllib.request, 'urlopen', lambda url: io.BytesIO(payload))
    return 'https://example.invalid/served.tgz'


def test_tarball_cleans_up_default_dir_after_chdir(
    tmp_path: Path, served_url: str
) -> None:
    origin = tmp_path / 'origin'
    other = tmp_path / 'other'
    origin.mkdir()
    other.mkdir()

    with (
        jaraco.context.pushd(origin),
        jaraco.context.tarball(served_url) as extracted,
    ):
        assert extracted == 'served'
        assert (origin / 'served' / 'contents.txt').read_text(
            encoding='utf-8'
        ) == 'archive contents'
        os.chdir(other)

    assert not (origin / 'served').exists()


def test_tarball_does_not_delete_same_named_dir_in_new_cwd(
    tmp_path: Path, served_url: str
) -> None:
    origin = tmp_path / 'origin'
    other = tmp_path / 'other'
    unrelated = other / 'served'
    origin.mkdir()
    unrelated.mkdir(parents=True)
    sentinel = unrelated / 'keep.txt'
    sentinel.write_text('precious', encoding='utf-8')

    with jaraco.context.pushd(origin), jaraco.context.tarball(served_url):
        os.chdir(other)

    assert not (origin / 'served').exists()
    assert sentinel.read_text(encoding='utf-8') == 'precious'


@pytest.mark.parametrize('target_factory', [str, Path])
def test_tarball_cleans_up_relative_target_dir_after_chdir(
    tmp_path: Path,
    served_url: str,
    target_factory: type[str | Path],
) -> None:
    origin = tmp_path / 'origin'
    other = tmp_path / 'other'
    unrelated = other / 'rel_out'
    origin.mkdir()
    unrelated.mkdir(parents=True)
    sentinel = unrelated / 'keep.txt'
    sentinel.write_text('precious', encoding='utf-8')
    rel_target = target_factory('rel_out')

    with (
        jaraco.context.pushd(origin),
        jaraco.context.tarball(served_url, target_dir=rel_target) as extracted,
    ):
        assert extracted == rel_target
        assert type(extracted) is type(rel_target)
        os.chdir(other)

    assert not (origin / 'rel_out').exists()
    assert sentinel.read_text(encoding='utf-8') == 'precious'


def test_tarball_preserves_body_exception_after_chdir(
    tmp_path: Path, served_url: str
) -> None:
    origin = tmp_path / 'origin'
    other = tmp_path / 'other'
    origin.mkdir()
    other.mkdir()

    with (
        jaraco.context.pushd(origin),
        pytest.raises(RuntimeError, match='body failed'),
        jaraco.context.tarball(served_url),
    ):
        os.chdir(other)
        raise RuntimeError('body failed')

    assert not (origin / 'served').exists()


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX resolves symlinks before ..')
def test_tarball_cleans_up_symlink_parent_traversal(
    tmp_path: Path, served_url: str
) -> None:
    origin = tmp_path / 'origin'
    other_deep = tmp_path / 'other' / 'deep'
    origin.mkdir()
    other_deep.mkdir(parents=True)
    (origin / 'link').symlink_to(other_deep)

    precious = origin / 'target'
    precious.mkdir()
    sentinel = precious / 'keep.txt'
    sentinel.write_text('precious', encoding='utf-8')

    with (
        jaraco.context.pushd(origin),
        jaraco.context.tarball(served_url, target_dir='link/../target'),
    ):
        assert (tmp_path / 'other' / 'target' / 'contents.txt').is_file()

    assert not (tmp_path / 'other' / 'target').exists()
    assert sentinel.read_text(encoding='utf-8') == 'precious'


def test_tarball_cleans_up_when_pathlike_fails_on_second_conversion(
    tmp_path: Path, served_url: str
) -> None:
    class FlakyTarget(os.PathLike[str]):
        def __init__(self) -> None:
            self.calls = 0

        def __fspath__(self) -> str:
            self.calls += 1
            if self.calls >= 2:
                raise OSError('path unavailable')
            return 'out'

    target = FlakyTarget()
    with (
        jaraco.context.pushd(tmp_path),
        pytest.raises(OSError, match='path unavailable'),
        jaraco.context.tarball(served_url, target_dir=target),
    ):
        pytest.fail('should not yield after extraction error')  # pragma: no cover

    assert not (tmp_path / 'out').exists()


def test_tarball_cleans_up_when_realpath_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty_archive = io.BytesIO()
    with tarfile.open(fileobj=empty_archive, mode='w:gz'):
        pass
    payload = empty_archive.getvalue()
    monkeypatch.setattr(urllib.request, 'urlopen', lambda url: io.BytesIO(payload))

    def fail_realpath(path: object, *, strict: object = False) -> str:
        raise OSError('cwd unavailable')

    monkeypatch.setattr(os.path, 'realpath', fail_realpath)
    with (
        jaraco.context.pushd(tmp_path),
        pytest.raises(OSError, match='cwd unavailable'),
        jaraco.context.tarball('https://example.invalid/empty.tgz', target_dir='out'),
    ):
        pytest.fail('should not yield after realpath error')  # pragma: no cover

    assert not (tmp_path / 'out').exists()


@pytest.mark.skipif(
    sys.platform == 'win32',
    reason='Windows cannot remove the current working directory',
)
def test_tarball_cleans_up_with_unlinked_cwd(tmp_path: Path, served_url: str) -> None:
    doomed = tmp_path / 'doomed'
    doomed.mkdir()
    with jaraco.context.pushd(doomed):
        doomed.rmdir()
        with (
            pytest.raises(FileNotFoundError),
            jaraco.context.tarball(served_url, target_dir='../target'),
        ):
            pytest.fail('should not yield with unlinked cwd')  # pragma: no cover

    assert not (tmp_path / 'target').exists()
