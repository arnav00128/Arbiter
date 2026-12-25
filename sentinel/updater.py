# phase 2 todo optional script to grab fresh sha256s from malwarebazaar recent txt
# stream to a temp file first then swap hashes txt so we dont break it
# skip comment lines and keep the eicar test hashes

from pathlib import Path


def update_hashes(out_file: str | Path) -> int:
    raise NotImplementedError("TODO: download and merge SHA-256 feed into hashes.txt")
