"""Tests for recursive FTP listing/download (nxc/protocols/ftp.py)."""
from importlib.util import module_from_spec, spec_from_file_location
from os.path import dirname, join
from types import MethodType, SimpleNamespace
from unittest.mock import MagicMock

import pytest


@pytest.fixture(scope="module")
def ftp_module():
    ftp_path = join(dirname(dirname(__file__)), "nxc", "protocols", "ftp.py")
    spec = spec_from_file_location("protocol", ftp_path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_ftp_instance(ftp_module, conn, max_recurse_depth=50):
    instance = SimpleNamespace(
        host="127.0.0.1",
        port=21,
        args=SimpleNamespace(max_recurse_depth=max_recurse_depth),
        logger=MagicMock(),
        conn=conn,
    )
    # These methods call other self.<method>() methods on the real ftp class; bind the
    # real implementations onto our SimpleNamespace stand-in so those cross-calls resolve
    for name in ("list_entries", "walk_remote_tree", "get_file", "recursive_get_directory", "recursive_list_directory"):
        setattr(instance, name, MethodType(getattr(ftp_module.ftp, name), instance))
    return instance


# --- parse_list_line ---------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("drwxr-xr-x    2 user     group        4096 Jan 01 00:00 subdir", ("subdir", True)),
        ("-rw-r--r--    1 user     group        1234 Jan 01 00:00 file.txt", ("file.txt", False)),
        ("-rw-r--r--    1 user     group        1234 Jan 01 00:00 file with spaces.txt", ("file with spaces.txt", False)),
        # LIST can't tell us whether a symlink's target is a file or directory, so we treat
        # it as a directory candidate - walk_remote_tree resolves this by trying to cwd into it
        ("lrwxrwxrwx    1 user     group          10 Jan 01 00:00 link -> /etc", ("link", True)),
        ("lrwxrwxrwx    1 user     group          10 Jan 01 00:00 dirlink -> loop", ("dirlink", True)),
        ("12-02-26  08:40AM       <DIR>          subdir", ("subdir", True)),
        ("12-02-26  08:40AM                 1234 file.txt", ("file.txt", False)),
        ("total 8", None),
        ("", None),
    ],
)
def test_parse_list_line(ftp_module, line, expected):
    assert ftp_module.parse_list_line(line) == expected


# --- is_safe_entry_name --------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("file.txt", True),
        ("sub dir", True),
        (".hidden", True),
        (".", False),
        ("..", False),
        ("", False),
        ("../../etc/passwd", False),
        ("a/b", False),
        ("a\\b", False),
        ("evil\x00name", False),
    ],
)
def test_is_safe_entry_name(ftp_module, name, expected):
    assert ftp_module.is_safe_entry_name(name) is expected


# --- list_entries ---------------------------------------------------------


def test_list_entries_uses_mlsd_when_available(ftp_module):
    conn = MagicMock()
    conn.mlsd.return_value = [
        (".", {"type": "cdir"}),
        ("..", {"type": "pdir"}),
        ("sub", {"type": "dir"}),
        ("file.txt", {"type": "file"}),
    ]
    instance = make_ftp_instance(ftp_module, conn)

    entries = ftp_module.ftp.list_entries(instance)

    assert entries == [("sub", True), ("file.txt", False)]
    conn.retrlines.assert_not_called()


def test_list_entries_falls_back_to_list_when_mlsd_unsupported(ftp_module):
    conn = MagicMock()
    conn.mlsd.side_effect = ftp_module.error_perm("502 MLSD not understood")

    def fake_retrlines(cmd, callback):
        for line in [
            "drwxr-xr-x 2 u g 4096 Jan 01 00:00 sub",
            "-rw-r--r-- 1 u g 1234 Jan 01 00:00 file.txt",
            "total 8",
        ]:
            callback(line)

    conn.retrlines.side_effect = fake_retrlines
    instance = make_ftp_instance(ftp_module, conn)

    entries = ftp_module.ftp.list_entries(instance)

    assert entries == [("sub", True), ("file.txt", False)]


# --- walk_remote_tree ------------------------------------------------------


class FakeFtpTree:
    """A minimal fake FTP connection that simulates a directory tree for walk_remote_tree.

    `aliases` maps a literal cwd-concatenated path to the canonical path the server
    reports via pwd() after entering it - used to simulate a symlink pointing back at an
    already-visited directory (the literal path differs, but the canonical one doesn't).
    """

    def __init__(self, tree, root="/", aliases=None):
        # tree: {"/": [("sub", True), ("file.txt", False)], "/sub": [...], ...}
        self.tree = tree
        self.aliases = aliases or {}
        self.cwd_path = root

    def list_entries_for(self, path):
        return self.tree.get(path, [])

    def pwd(self):
        return self.cwd_path

    def cwd(self, target):
        if target == "..":
            self.cwd_path = self.cwd_path.rsplit("/", 1)[0] or "/"
            return
        if target.startswith("/"):
            new_path = target.rstrip("/") or "/"
        else:
            new_path = (self.cwd_path.rstrip("/") + "/" + target) if self.cwd_path != "/" else "/" + target
        new_path = self.aliases.get(new_path, new_path)
        if new_path not in self.tree:
            raise RuntimeError(f"550 No such directory: {new_path}")
        self.cwd_path = new_path


def make_tree_instance(ftp_module, tree, root="/", max_recurse_depth=50, aliases=None):
    fake = FakeFtpTree(tree, root, aliases=aliases)
    conn = MagicMock()
    conn.pwd.side_effect = fake.pwd
    conn.cwd.side_effect = fake.cwd

    def mlsd(*_args, **_kwargs):
        raise ftp_module.error_perm("502 MLSD not understood")

    conn.mlsd.side_effect = mlsd

    def retrlines(_cmd, callback):
        for name, is_dir in fake.list_entries_for(fake.cwd_path):
            kind = "d" if is_dir else "-"
            callback(f"{kind}rwxr-xr-x 2 u g 4096 Jan 01 00:00 {name}")

    conn.retrlines.side_effect = retrlines
    return make_ftp_instance(ftp_module, conn, max_recurse_depth=max_recurse_depth)


def test_walk_remote_tree_basic(ftp_module):
    tree = {
        "/": [("sub", True), ("top.txt", False)],
        "/sub": [("nested.txt", False)],
    }
    instance = make_tree_instance(ftp_module, tree)

    results = list(ftp_module.ftp.walk_remote_tree(instance))

    assert results == [
        (("sub",), True),
        (("sub", "nested.txt"), False),
        (("top.txt",), False),
    ]
    # cwd must be restored to where the walk started
    assert instance.conn.pwd() == "/"


def test_walk_remote_tree_rejects_path_traversal_names(ftp_module):
    tree = {
        "/": [("..", True), ("../evil", False), ("ok.txt", False)],
    }
    instance = make_tree_instance(ftp_module, tree)

    results = list(ftp_module.ftp.walk_remote_tree(instance))

    assert results == [(("ok.txt",), False)]


def test_walk_remote_tree_breaks_symlink_cycle(ftp_module):
    # "/loop/back/loop" is a symlink whose canonical target is "/loop" (already visited),
    # simulating a symlink cycle back up the tree
    tree = {
        "/": [("loop", True)],
        "/loop": [("back", True)],
        "/loop/back": [("loop", True)],
    }
    instance = make_tree_instance(ftp_module, tree, aliases={"/loop/back/loop": "/loop"})

    results = list(ftp_module.ftp.walk_remote_tree(instance))

    # The walk must terminate, having entered the symlink once but not re-descended into it
    names = [r[0] for r in results]
    assert names.count(("loop", "back", "loop")) == 1
    assert names.count(("loop", "back", "loop", "back")) == 0
    assert instance.conn.pwd() == "/"


def test_recursive_list_directory_breaks_loop_back_to_root(ftp_module):
    # "loop" is a symlink whose canonical target is "/" itself (the directory the walk
    # started in) - walk_remote_tree alone wouldn't catch this since it never adds its
    # own starting directory to the visited-set; recursive_list_directory must seed it.
    tree = {
        "/": [("loop", True), ("top.txt", False)],
    }
    instance = make_tree_instance(ftp_module, tree, aliases={"/loop": "/"})

    lines = instance.recursive_list_directory()

    assert lines.count("loop/") == 1
    assert "top.txt" in lines
    # No infinite recursion: the only files found are the single top-level file
    assert sum(1 for line in lines if not line.endswith("/")) == 1


def test_walk_remote_tree_respects_max_depth(ftp_module):
    tree = {"/": [("a", True)], "/a": [("b", True)], "/a/b": [("c", True)], "/a/b/c": [("d.txt", False)]}
    instance = make_tree_instance(ftp_module, tree, max_recurse_depth=1)

    results = list(ftp_module.ftp.walk_remote_tree(instance))
    names = [r[0] for r in results]

    assert ("a",) in names
    assert ("a", "b") in names
    # depth 2 (a/b/c) should not be descended into
    assert ("a", "b", "c") not in names


def test_walk_remote_tree_one_bad_subdir_does_not_abort_siblings(ftp_module):
    conn = MagicMock()
    conn.pwd.return_value = "/"

    def cwd(target):
        if target == "bad":
            raise ftp_module.error_perm("550 Permission denied")

    conn.cwd.side_effect = cwd

    def mlsd(*_a, **_k):
        raise ftp_module.error_perm("502 not understood")

    conn.mlsd.side_effect = mlsd

    def retrlines(_cmd, callback):
        callback("drwxr-xr-x 2 u g 4096 Jan 01 00:00 bad")
        callback("-rw-r--r-- 1 u g 4096 Jan 01 00:00 good.txt")

    conn.retrlines.side_effect = retrlines
    instance = make_ftp_instance(ftp_module, conn)

    results = list(ftp_module.ftp.walk_remote_tree(instance))

    assert (("good.txt",), False) in results
    assert not any(r[0] == ("bad",) for r in results)


# --- recursive_get_directory: path traversal / tree recreation ------------


def test_recursive_get_directory_writes_within_destination_only(ftp_module, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    tree = {
        "/loot": [("..", True), ("sub", True), ("top.txt", False)],
        "/loot/sub": [("nested.txt", False)],
    }
    conn = MagicMock()
    fake = FakeFtpTree(tree, root="/loot")
    conn.pwd.side_effect = fake.pwd
    conn.cwd.side_effect = fake.cwd
    conn.encoding = "utf-8"

    def mlsd(*_a, **_k):
        raise ftp_module.error_perm("502 not understood")

    conn.mlsd.side_effect = mlsd

    def retrlines(_cmd, callback):
        for name, is_dir in fake.list_entries_for(fake.cwd_path):
            kind = "d" if is_dir else "-"
            callback(f"{kind}rwxr-xr-x 2 u g 4096 Jan 01 00:00 {name}")

    conn.retrlines.side_effect = retrlines

    def retrbinary(cmd, writer):
        writer(f"contents of {cmd}".encode())

    conn.retrbinary.side_effect = retrbinary

    instance = make_ftp_instance(ftp_module, conn)

    ftp_module.ftp.recursive_get_directory(instance, "/loot")

    top_file = tmp_path / "loot" / "top.txt"
    nested_file = tmp_path / "loot" / "sub" / "nested.txt"
    assert top_file.is_file()
    assert nested_file.is_file()
    # The malicious ".." entry must never have been written anywhere outside tmp_path
    escaped = tmp_path.parent / "top.txt"
    assert not escaped.exists()
    for p in tmp_path.rglob("*"):
        assert str(p).startswith(str(tmp_path))


def test_get_file_dest_path_creates_parent_dirs(ftp_module, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    conn = MagicMock()
    conn.encoding = "utf-8"

    def retrbinary(cmd, writer):
        writer(b"hello")

    conn.retrbinary.side_effect = retrbinary
    instance = make_ftp_instance(ftp_module, conn)

    dest = str(tmp_path / "a" / "b" / "file.txt")
    result = ftp_module.ftp.get_file(instance, "file.txt", dest_path=dest)

    assert result is True
    assert (tmp_path / "a" / "b" / "file.txt").read_bytes() == b"hello"
