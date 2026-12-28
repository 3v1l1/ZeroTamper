"""H-1. Do not lose installed architectures to an absent package record."""
import unittest
from unittest.mock import patch
from zerotamper import dpkg_adapter as deb
from zerotamper.package_exec import PackageExecution

class ArchitectureDiscovery(unittest.TestCase):
    def expand(self,extra,arches=('amd64','i386'),ssl=True):
        raw=''.join(f'libc6:{a}\t{a}\tinstalled\tok\n' for a in arches)
        if ssl:
            raw+='libssl3t64:amd64\tamd64\tinstalled\tok\n'
        result=PackageExecution(0,(extra+'\n'+raw).encode(),b'',False,'')
        scope=dict(packages=['libc6','libssl3','libssl3t64'],limitations=[])
        with patch.object(deb,'_run_dpkg',return_value=result):
            return deb.expand_architectures(scope)

    def test_ubuntu_placeholder(self):
        r=self.expand('libssl3\t\tnot-installed\t')
        self.assertEqual(r['packages'],['libc6:amd64','libc6:i386','libssl3t64'])
        self.assertFalse(r['limitations'])

    def test_debian_placeholder(self):
        r=self.expand('libssl3\t\tnot-installed\tok')
        self.assertEqual(r['packages'],['libc6:amd64','libc6:i386','libssl3t64'])
        self.assertFalse(r['limitations'])

    def test_single_arch(self):
        r=self.expand('libssl3\t\tnot-installed\t',('amd64',))
        self.assertEqual(r['packages'],['libc6','libssl3t64'])
        self.assertFalse(r['limitations'])

    def test_neither_ssl_present(self):
        r=self.expand('libssl3\t\tnot-installed\t',ssl=False)
        self.assertIn('libc6:i386',r['packages'])
        self.assertIn('No installed OpenSSL 3 runtime identified.',r['limitations'])

    def test_invalid_records_remain_visible(self):
        for record in ('other\t\tnot-installed\t','libssl3:amd64\t\tnot-installed\t',
                       'libssl3\t\tinstalled\tok','libssl3\t\tnot-installed\treinstreq',
                       'libssl3\t\tnot-installed'):
            with self.subTest(record=record):
                self.assertTrue(self.expand(record)['limitations'])

    def test_required_missing_package_not_omitted(self):
        r=self.expand('libc6\t\tnot-installed\t',arches=())
        self.assertIn('libc6',r['packages'])
