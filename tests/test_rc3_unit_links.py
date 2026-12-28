"""Exercise the service-link policy in isolated, unprivileged fixtures."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from zerotamper import mining_startup as m


class UnitLinks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.base = self.root/"system"
        self.vendor = self.root/"vendor"
        for directory in (self.base, self.vendor):
            directory.mkdir(mode=0o755)
        self.target = self.vendor/"worker.service"
        self.target.write_text("ExecStart=/opt/xmrig --pass=private")
        self.target.chmod(0o644)
        self.link = self.base/"alias.service"
        self.link.symlink_to(self.target)
        # Simulate trusted ancestors outside the fixture, including sticky /tmp.
        parents = {(p.stat().st_dev,p.stat().st_ino) for p in self.root.parents}
        trusted = m._trusted
        for mock in (patch.object(m,"UNIT_ROOTS",{self.base:"system",self.vendor:"system"}),
                     patch.object(m,"_owned",side_effect=lambda st:st.st_uid==os.getuid()),
                     patch.object(m,"_trusted",side_effect=lambda st:
                         (st.st_dev,st.st_ino) in parents or trusted(st))):
            mock.start()
            self.addCleanup(mock.stop)

    def check(self, status="NOT CHECKED"):
        row = m.startup_result([(self.base,"unit",None)])
        self.assertEqual(row["status"],status,row)
        self.assertNotIn("private",row["detail"])
        return row["detail"]

    def test_absolute(self):
        detail = self.check("REVIEW")
        self.assertIn("alias.service",detail)
        self.assertIn("Linked services examined: 1",detail)

    def test_clean_target(self):
        self.target.write_text("ExecStart=/bin/true")
        self.check("NO FINDING")

    def test_wants(self):
        dep = self.base/"multi-user.target.wants"
        dep.mkdir(mode=0o755)
        self.link.rename(dep/self.link.name)
        self.assertIn("target.wants",self.check("REVIEW"))

    def test_requires_relative(self):
        self.link.unlink()
        dep = self.base/"example.service.requires"
        dep.mkdir(mode=0o755)
        self.target.rename(self.base/self.target.name)
        (dep/"linked.service").symlink_to("../worker.service")
        self.assertIn("Linked services examined: 1", self.check("REVIEW"))

    def test_outside(self):
        outside = self.root/"other.service"
        self.target.rename(outside)
        self.link.unlink()
        self.link.symlink_to(outside)
        self.check()

    def test_cross_scope(self):
        with patch.dict(m.UNIT_ROOTS,{self.vendor:"user"}):
            self.check()

    def test_wrong_link_owner(self):
        with patch.object(m,"_owned",return_value=False):
            self.check()

    def test_policy_without_fixture_mocks(self):
        self.doCleanups()
        self.assertFalse(m._trusted(SimpleNamespace(st_uid=123,st_mode=0o644)))
        self.assertFalse(m._trusted(SimpleNamespace(st_uid=0,st_mode=0o664)))
        self.assertTrue(m._trusted(SimpleNamespace(st_uid=0,st_mode=0o644)))

    def test_writable_target(self):
        self.target.chmod(0o666)
        self.check()

    def test_writable_parent(self):
        self.vendor.chmod(0o775)
        self.check()

    def test_target_link_chain(self):
        real = self.vendor/"real.service"
        self.target.rename(real)
        self.target.symlink_to(real)
        self.check()

    def test_target_directory_link(self):
        real = self.root/"real"
        self.vendor.rename(real)
        self.vendor.symlink_to(real)
        self.check()

    def test_dangling(self):
        self.target.unlink()
        self.check()

    def test_pipe(self):
        self.target.unlink()
        os.mkfifo(self.target)
        self.check()

    def test_changed_link_keeps_observed_alert(self):
        read = os.read
        def change(fd, size):
            data = read(fd,size)
            self.link.unlink()
            return data
        with patch.object(m.os,"read",side_effect=change):
            self.assertIn("Incomplete items: 1",self.check("REVIEW"))

    def test_byte_limit(self):
        with patch.object(m,"MAX_BYTES",4):
            self.check()

    def test_dependency_directory_link(self):
        self.link.unlink()
        (self.base/"bad.target.wants").symlink_to(self.vendor)
        self.check()
