"""scripts/util.py: 'no record' (empty, exit 0) vs database error (stderr, exit 1)."""

import hashlib
import socket

import pytest

psycopg2 = pytest.importorskip("psycopg2")
from scripts import util  # noqa: E402

MD5_ABC = hashlib.md5(b"abc").hexdigest()


class Cur:
    def __init__(self, db):
        self.db = db

    def execute(self, sql, params=None):
        self.db.log.append((sql, params))
        if self.db.err:
            raise psycopg2.OperationalError("down")

    def fetchone(self):
        return self.db.row

    def close(self):
        pass


class DB:
    def __init__(self, row=None, err=False):
        self.row, self.err, self.log, self.closed = row, err, [], False

    def cursor(self):
        return Cur(self)

    def close(self):
        self.closed = True


@pytest.fixture
def fw(tmp_path):
    p = tmp_path / "fw.bin"
    p.write_bytes(b"abc")
    return str(p)


def patch(monkeypatch, db):
    monkeypatch.setattr(util.psycopg2, "connect", lambda **kw: db)


def test_found_and_not_found(monkeypatch, fw, capsys):
    db = DB(row=(9,))
    patch(monkeypatch, db)
    assert util.get_iid(fw, "h") == 9
    sql, params = db.log[0]
    assert "%s" in sql and MD5_ABC not in sql and params == (MD5_ABC,) and db.closed
    patch(monkeypatch, DB(row=None))
    assert util.get_iid(fw, "h") == ""
    assert util.main(["util.py", "get_iid", fw, "h"]) == 0
    assert capsys.readouterr().out == "\n"


def test_database_error_is_not_no_record(monkeypatch, fw, capsys):
    db = DB(err=True)
    patch(monkeypatch, db)
    with pytest.raises(psycopg2.Error):
        util.get_iid(fw, "h")
    assert db.closed
    assert util.main(["util.py", "get_iid", fw, "h"]) == 1
    cap = capsys.readouterr()
    assert cap.out == "" and "down" in cap.err
    assert util.main(["util.py", "get_brand", fw, "h"]) == 1


def test_get_brand(monkeypatch, fw):
    db = DB(row=("netgear",))
    patch(monkeypatch, db)
    assert util.get_brand(fw, "h") == "netgear"
    assert db.log[0][1] == (MD5_ABC,)


class ExtractionDB(DB):
    """For `with closing(connection) as db, db, db.cursor() as cur`."""
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def cursor(self):
        cur = Cur(self)
        cur.rowcount = 1
        type(cur).__enter__ = lambda c: c
        type(cur).__exit__ = lambda c, *exc: False
        return cur


@pytest.mark.linux
def test_register_image_with_a_name_that_is_not_utf8(monkeypatch, tmp_path):
    import os
    path = os.path.join(os.fsencode(tmp_path), b"a\xff\xc3\xbc.bin")
    with open(path, "wb") as f:
        f.write(b"abc")
    db = ExtractionDB(row=(7,))
    patch(monkeypatch, db)
    assert util.register_image(os.fsdecode(path), "br\udcfe", "h") == "7"
    given = [p for _, params in db.log for p in params or ()]
    assert "a\\xff\u00fc.bin" in given and "br\\xfe" in given
    for value in given:
        value.encode("utf-8")                    # else psycopg2 raises UnicodeEncodeError


def test_register_image_of_a_file_that_has_changed(monkeypatch, fw):
    db = ExtractionDB(row=(7,))
    patch(monkeypatch, db)
    assert util.register_image(fw, "b", "h", digest=MD5_ABC) == "7"
    del db.log[:]
    with pytest.raises(ValueError, match="changed meanwhile"):
        util.register_image(fw, "b", "h", digest="0" * 32)
    assert db.log == []


def test_image_filename(monkeypatch):
    for row, answer in ((("a.zip",), "a.zip"), (None, None)):
        db = DB(row=row)
        patch(monkeypatch, db)
        assert util.image_filename("7", "h") == answer
        assert db.log[0][1] == ("7",) and db.closed


def test_rootfs_extracted(monkeypatch):
    for row, answer in (((True,), True), ((False,), False), ((None,), False), (None, False)):
        db = DB(row=row)
        patch(monkeypatch, db)
        assert util.rootfs_extracted("7", "h") is answer
        assert db.log[0][1] == ("7",) and db.closed


def test_database_error_text_is_printable(monkeypatch, fw, capsys):
    def boom(**kw):
        raise psycopg2.OperationalError("FATAL: \x1b]0;PWNED\x07\n\tno")
    monkeypatch.setattr(util.psycopg2, "connect", boom)
    assert util.main(["util.py", "get_iid", fw, "h"]) == 1
    assert capsys.readouterr() == ("", "util.py: get_iid failed: FATAL: ?]0;PWNED? no\n")


def test_lookups_give_up_on_a_port_that_never_answers(monkeypatch, fw, capsys):
    """Like any other database error; before, they (and Ctrl-C) waited for ever."""
    real, limits = util.psycopg2.connect, []

    def connect(**kw):
        limits.append(kw["connect_timeout"])
        return real(**dict(kw, connect_timeout=2))       # libpq's minimum
    with socket.create_server(("127.0.0.1", 0)) as mute:
        monkeypatch.setenv("FIRMAE_DB_PORT", str(mute.getsockname()[1]))
        monkeypatch.setattr(util.psycopg2, "connect", connect)
        assert util.main(["util.py", "get_iid", fw, "127.0.0.1"]) == 1
    cap = capsys.readouterr()
    assert cap.out == "" and "get_iid failed" in cap.err and "timeout expired" in cap.err

    def record(**kw):
        limits.append(kw["connect_timeout"])
        return DB()
    monkeypatch.setattr(util.psycopg2, "connect", record)
    for lookup, what in ((util.get_brand, fw), (util.image_filename, "7"), (util.rootfs_extracted, "7")):
        lookup(what, "h")
    assert limits == [15] * 4


def test_check_connection(monkeypatch):
    patch(monkeypatch, DB())
    assert util.check_connection("h") == 0

    def boom(**kw):
        raise psycopg2.OperationalError("x")
    monkeypatch.setattr(util.psycopg2, "connect", boom)
    assert util.check_connection("h") == 1
    assert util.main(["util.py", "check_connection", "_", "h"]) == 1


@pytest.mark.parametrize("error, shown", [
    (psycopg2.OperationalError('FATAL:  password authentication failed\n\tfor user "u"\n'),
     'FATAL: password authentication failed for user "u"'),
    (psycopg2.OperationalError("x" * 5000), "x" * 1000), (psycopg2.OperationalError(""), "OperationalError"),
    (psycopg2.OperationalError("a\x1b]0;PWNED\x07\x1b[2J\x08\x9b31m\u202e ge\u00e7ersiz"),
     "a?]0;PWNED??[2J??31m? ge\u00e7ersiz"),
    (ValueError("may quote its input"), "ValueError")])
def test_check_connection_prints_the_reason_in_one_line(monkeypatch, capsys, error, shown):
    def boom(**kw):
        raise error
    monkeypatch.setattr(util.psycopg2, "connect", boom)
    assert util.main(["util.py", "check_connection", "_", "h"]) == 1
    assert capsys.readouterr() == (shown + "\n", "")
    patch(monkeypatch, DB())
    assert util.main(["util.py", "check_connection", "_", "h"]) == 0 and capsys.readouterr() == ("", "")


@pytest.mark.linux
@pytest.mark.parametrize("password", ["s3cret", "s3 cret'\\ host=s3cret", "'s3cret", "s3cret\udcff", "s3cret" * 500])
def test_reason_of_the_real_libpq_does_not_contain_the_password(monkeypatch, capsys, password):
    monkeypatch.setenv("FIRMAE_DB_PASSWORD", password)
    monkeypatch.setenv("FIRMAE_DB_PORT", "1")             # nothing listens there
    assert util.check_connection("127.0.0.1") == 1
    out = capsys.readouterr().out
    assert "s3" not in out and "cret" not in out and out.count("\n") == 1
    assert out == "UnicodeEncodeError\n" if "\udcff" in password else "port 1 failed" in out
