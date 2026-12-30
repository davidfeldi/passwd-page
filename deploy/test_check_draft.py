import hashlib
from pathlib import Path
import tempfile
import unittest

from check_draft import verify_draft


class DraftTest(unittest.TestCase):
    def test_only_complete_matching_draft_can_publish(self):
        with tempfile.TemporaryDirectory() as folder:
            dist = Path(folder)
            assets = []
            for name in ["checksums.txt", "client.tar.gz", "client.zip"]:
                data = name.encode()
                (dist / name).write_bytes(data)
                assets.append(dict(name=name, digest="sha256:" + hashlib.sha256(data).hexdigest(),
                                   state="uploaded"))
            draft = dict(databaseId=42, isDraft=True, tagName="v1.0.0", assets=assets)
            self.assertEqual(verify_draft(draft, "v1.0.0", dist), 42)
            for change in [
                dict(isDraft=False), dict(tagName="v1.0.1"), dict(databaseId=None),
                dict(assets=assets[:-1]), dict(assets=assets + [assets[0]]),
                dict(assets=[dict(assets[0], state="started"), *assets[1:]]),
                dict(assets=[dict(assets[0], digest=None), *assets[1:]]),
            ]:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    verify_draft({**draft, **change}, "v1.0.0", dist)
            (dist / "client.tar.gz").write_bytes(b"different build")
            with self.assertRaises(ValueError):
                verify_draft(draft, "v1.0.0", dist)
