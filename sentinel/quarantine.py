# phase 2 todo reversible quarantine vault with sqlite
# table idea id original_path stored_path sha256 reason score status created_at
# move file into data/quarantine with uuid name strip write and exec perms and dont auto delete till user confirms

from pathlib import Path


class QuarantineStore:
    def __init__(self, db_path: str | Path, vault_dir: str | Path) -> None:
        self.db_path = Path(db_path)
        self.vault_dir = Path(vault_dir)

    def quarantine_file(self, path: str | Path, reason: str, score: float, sha256: str = "") -> str:
        raise NotImplementedError("TODO: move file into vault and insert sqlite row")

    def restore_file(self, record_id: str) -> str:
        raise NotImplementedError("TODO: copy back to original_path and mark status='restored'")

    def delete_file(self, record_id: str) -> bool:
        raise NotImplementedError("TODO: restore write permission before unlink, mark status='deleted'")

    def list_items(self) -> list[dict]:
        raise NotImplementedError("TODO: query pending quarantine rows")
