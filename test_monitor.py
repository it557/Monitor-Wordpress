import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import monitor as m


class Filters(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.wp = self.root / 'vhosts/site/wp-content'
        self.logs = self.wp / 'wflogs'
        self.logs.mkdir(parents=True)
        for file in ('wordfence/wordfence.php', 'wp-super-cache/wp-cache.php'):
            plugin = self.wp / 'plugins' / file
            plugin.parent.mkdir(parents=True)
            plugin.touch()

    def test_rules(self):
        rules = (m.WF_HEADER % b'' + b''.join(
            b'$this->rules[%d] = wfWAFRule::create($this, %d, NULL, array());\n' % (i, i)
            for i in range(500)) + b'?>')
        self.assertTrue(m.generated_rules(rules))
        for bad in (rules + b'<?php echo 1;', rules.replace(b'NULL', b"('test')()"),
                    rules.replace(b'NULL', b'other()'), rules.replace(b'100;', b'0;'),
                    rules[:500] + b'?>'):
            self.assertFalse(m.generated_rules(bad))

    def test_scan(self):
        mail = self.root / 'dummy.py'
        mail.write_text("import datetime\nHOSTNAME='test'\nnow_local=datetime.datetime.now\n"
                        "def send_email(*args): pass\n")
        cache = self.wp / 'cache/supercache/site' / ('meta-wp-cache-' + 'a'*32 + '.php')
        cache.parent.mkdir(parents=True)
        cfg = self.logs / 'config-transient.php'
        prefix = b"<?php exit('Access denied'); __halt_compiler(); ?>\n****"
        cache.write_bytes(b'old')
        cfg.write_bytes(b'old')
        report = self.root / 'file-monitor-last-report.txt'
        with patch.multiple(m, STATE=self.root/'test.db', ROOTS=[str(self.root/'vhosts')], PROGRAM=mail):
            m.scan()
            cfg.write_bytes(prefix + b'data')
            cache.write_bytes(b'<?php die(); ?>{"headers":{"Test":"abc"}}')
            m.scan()
            self.assertFalse(report.exists())
            (self.logs/'config-synced.php').write_bytes(prefix)
            cfg.write_bytes(b'<?php echo 1;')
            cache.write_bytes(cache.read_bytes()+b'<?php echo 2;')
            m.scan()
            self.assertEqual(len(report.read_text().splitlines()), 3)
            report.unlink()
            m.scan()
            self.assertFalse(report.exists())


if __name__ == '__main__':
    unittest.main()
