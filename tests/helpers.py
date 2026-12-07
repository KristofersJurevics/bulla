import tempfile
from pathlib import Path

from bulla.core import Bulla


class TempBulla:
    """An unsealed Bulla in a throwaway directory (fsync off to keep tests fast).

    Phase 2: custody is initialized 3-of-5 (recovery 4-of-5) and the helper keeps
    three custodian shares so reopen() can unseal again."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="bulla-test-", ignore_cleanup_errors=True)
        self.home = Path(self._tmp.name)
        self.b, self.init = Bulla.init(self.home, durable=False)
        self.shares = self.init.custody_shares[:3]

    def reopen(self) -> Bulla:
        self.b.close()
        self.b = Bulla.open(self.home, self.shares, durable=False)
        return self.b

    def close(self):
        self.b.close()
        self._tmp.cleanup()
