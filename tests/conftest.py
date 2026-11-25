import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class FakeResolver:
    def __init__(self, records: dict):
        self.records = {(k[0].lower(), k[1]): v for k, v in records.items()}

    def query(self, name, rtype):
        return list(self.records.get((name.lower(), rtype), []))
