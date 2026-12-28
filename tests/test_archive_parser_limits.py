import gzip
import io
import tarfile
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from zerotamper import __main__ as app
from zerotamper import archive as _archive_module


class ArchiveParserLimitTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name)
        self.archive = self.root / "test.tar.gz"
        self.workspace = self.root / "unpacked"
        self.workspace.mkdir(mode=0o700)

    def header(self, name, kind, size=0):
        item = tarfile.TarInfo(name)
        item.type = kind
        item.size = size
        return item.tobuf(format=tarfile.USTAR_FORMAT)

    def metadata(self, payload=b"folder/file\0"):
        padding = b"\0" * ((-len(payload)) % 512)

        return (
            self.header(
                "././@LongLink",
                tarfile.GNUTYPE_LONGNAME,
                len(payload)
            )
            + payload
            + padding
        )

    def write_raw(self, data):
        self.archive.write_bytes(
            gzip.compress(data + b"\0" * 1024)
        )

    def root_header(self):
        return self.header("folder", tarfile.DIRTYPE)

    def file_header(self):
        return self.header("folder/file", tarfile.REGTYPE)

    def extract(self):
        return app.extract_private_folder(
            self.archive, self.workspace
        )

    def test_oversized_metadata(self):
        self.write_raw(
            self.header(
                "metadata",
                tarfile.XHDTYPE,
                65537
            )
        )

        with self.assertRaisesRegex(
            ValueError, "metadata size limit"
        ):
            self.extract()

    def test_combined_metadata_limit(self):
        self.write_raw(
            self.root_header()
            + self.metadata()
            + self.metadata()
            + self.file_header()
        )

        with patch.object(
            _archive_module, "ARCHIVE_MAX_METADATA_TOTAL", 20
        ):
            with self.assertRaisesRegex(
                ValueError, "Combined metadata limit"
            ):
                self.extract()

    def test_metadata_nesting_limit(self):
        self.write_raw(
            self.root_header()
            + self.metadata() * 4
            + self.file_header()
        )

        with patch.object(
            _archive_module, "ARCHIVE_MAX_METADATA_DEPTH", 2
        ):
            with self.assertRaisesRegex(
                ValueError, "Metadata nesting limit"
            ):
                self.extract()

    def test_header_count_limit(self):
        self.write_raw(
            self.root_header()
            + self.metadata() * 3
            + self.file_header()
        )

        with patch.object(
            _archive_module, "ARCHIVE_MAX_ENTRIES", 2
        ):
            with self.assertRaisesRegex(
                ValueError, "header count limit"
            ):
                self.extract()

    def test_sparse_header_rejected(self):
        self.write_raw(
            self.root_header()
            + self.header(
                "folder/sparse",
                tarfile.GNUTYPE_SPARSE
            )
        )

        with self.assertRaises(ValueError):
            self.extract()

    def test_global_metadata_rejected(self):
        self.write_raw(
            self.header(
                "global",
                tarfile.XGLTYPE
            )
        )

        with self.assertRaisesRegex(
            ValueError, "Global archive metadata"
        ):
            self.extract()

    def test_decompression_limit(self):
        self.write_raw(
            self.root_header()
            + self.file_header()
            + b"\0" * (128 * 1024)
        )

        with patch.object(
            _archive_module, "ARCHIVE_MAX_STREAM", 32 * 1024
        ):
            with self.assertRaisesRegex(
                ValueError, "Decompressed archive limit"
            ):
                self.extract()

    def test_processing_deadline(self):
        self.write_raw(self.root_header())

        with patch.object(
            _archive_module, "ARCHIVE_MAX_SECONDS", 0
        ):
            with self.assertRaisesRegex(
                ValueError, "processing deadline"
            ):
                self.extract()

    def test_corrupted_gzip_trailer(self):
        self.write_raw(
            self.root_header()
            + self.file_header()
        )

        data = bytearray(self.archive.read_bytes())
        data[-8] ^= 1
        self.archive.write_bytes(data)

        with self.assertRaises(tarfile.ReadError):
            self.extract()

    def check_long_filename(self, archive_format):
        name = "a" * 120
        payload = b"ZeroTamper metadata test"

        with tarfile.open(
            self.archive,
            "w:gz",
            format=archive_format
        ) as tar:

            root = tarfile.TarInfo("folder")
            root.type = tarfile.DIRTYPE
            tar.addfile(root)

            item = tarfile.TarInfo("folder/" + name)
            item.size = len(payload)
            tar.addfile(item, io.BytesIO(payload))

        restored = self.extract()

        self.assertEqual(
            (restored / name).read_bytes(),
            payload
        )

    def test_valid_gnu_metadata(self):
        self.check_long_filename(tarfile.GNU_FORMAT)

    def test_valid_pax_metadata(self):
        self.check_long_filename(tarfile.PAX_FORMAT)


if __name__ == "__main__":
    unittest.main()
