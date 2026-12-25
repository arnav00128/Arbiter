from sentinel.hash_db import HashDB


def test_loads_sha256_and_md5(tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text(
        "\n".join(
            [
                "# comment line",
                "",
                "bad-line-here",
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f;100;EICAR",
                "44d88612fea8a8f36de82e1278abb02f;85;EICAR-MD5",
                "0123456789abcdef0123456789abcdef;TwoColumn",
            ]
        ),
        encoding="utf-8",
    )

    db = HashDB()
    assert db.load_file(hashes) == 3
    assert len(db) == 3

    sha_hit = db.lookup(sha256="275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F")
    assert sha_hit is not None
    assert sha_hit.algo == "sha256"
    assert sha_hit.score == 100
    assert sha_hit.label == "EICAR"

    md5_hit = db.lookup(md5="0123456789abcdef0123456789abcdef")
    assert md5_hit is not None
    assert md5_hit.score == 90
    assert md5_hit.label == "TwoColumn"

    assert db.lookup(sha256="0" * 64) is None
