"""tools/updater_manifest.py: every system gets its own signed file, and nothing unsigned goes in."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import updater_manifest  # noqa: E402


class Manifest(unittest.TestCase):
    def make(self, files):
        d = tempfile.mkdtemp()
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        return d

    def test_each_system_points_at_its_signed_file(self):
        d = self.make({
            "Airtight_2.0.0_x64-setup.exe": "x", "Airtight_2.0.0_x64-setup.exe.sig": "SIGWIN\n",
            "Airtight.app.tar.gz": "x", "Airtight.app.tar.gz.sig": "SIGMAC",
            "Airtight_2.0.0_amd64.AppImage": "x", "Airtight_2.0.0_amd64.AppImage.sig": "SIGLIN",
            "Airtight_2.0.0_x64_en-US.msi": "x", "Airtight_2.0.0_amd64.deb": "x",
        })
        m = updater_manifest.manifest(d, "v2.0.0", "AresWei/airtight", "notes")
        self.assertEqual(m["version"], "2.0.0")
        p = m["platforms"]
        self.assertEqual(sorted(p), ["darwin-aarch64", "darwin-x86_64", "linux-x86_64", "windows-x86_64"])
        self.assertEqual(p["windows-x86_64"]["signature"], "SIGWIN")
        self.assertEqual(p["darwin-aarch64"]["url"], "https://github.com/AresWei/airtight/releases/download/v2.0.0/Airtight.app.tar.gz")

    def test_an_unsigned_file_is_left_out(self):
        d = self.make({"Airtight_2.0.0_x64-setup.exe": "x", "Airtight.app.tar.gz": "x", "Airtight.app.tar.gz.sig": "S"})
        p = updater_manifest.manifest(d, "v2.0.0", "o/r", "")["platforms"]
        self.assertNotIn("windows-x86_64", p)
        self.assertIn("darwin-x86_64", p)

    def test_nothing_signed_is_an_error(self):
        with self.assertRaises(SystemExit):
            updater_manifest.manifest(self.make({"Airtight.dmg": "x"}), "v1", "o/r", "")


if __name__ == "__main__":
    unittest.main()
