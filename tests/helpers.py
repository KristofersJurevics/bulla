import tempfile
from pathlib import Path

from bulla.core import Bulla


class TempBulla:
    """A Bulla instance in a throwaway directory (fsync off to keep tests fast)."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="bulla-test-", ignore_cleanup_errors=True)
        self.home = Path(self._tmp.name)
        self.b = Bulla(self.home, durable=False)

    def reopen(self) -> Bulla:
        self.b.close()
        self.b = Bulla(self.home, durable=False)
        return self.b

    def close(self):
        self.b.close()
        self._tmp.cleanup()
