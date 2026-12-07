import unittest
from unittest.mock import patch
from types import SimpleNamespace
import cleaner


class CleanerTests(unittest.TestCase):
    def test_parse_and_deduplicate(self):
        self.assertEqual(cleaner.parse_names('foo.exe\nFOO.EXE\nbar.exe\n'), ['foo.exe', 'bar.exe'])

    def test_reject_unsafe_and_protected(self):
        for name in ['svchost.exe', 'EXPLORER.EXE', '../foo.exe', '*.exe', 'foo', 'pythonw.exe']:
            with self.subTest(name=name), self.assertRaises(ValueError):
                cleaner.parse_names(name)

    @patch('cleaner.sys.frozen', True, create=True)
    @patch('cleaner.sys.executable', r'C:\Apps\QuietStart.exe')
    def test_frozen_worker_uses_executable_without_script(self):
        self.assertEqual(cleaner.worker_args(), [r'C:\Apps\QuietStart.exe', '--background'])
        self.assertFalse(cleaner.valid_name('quietstart.exe'))

    @patch('cleaner.run_hidden')
    def test_only_selected_running_names_are_closed(self, run):
        run.side_effect = [SimpleNamespace(returncode=0, stdout='"foo.exe","42"\n"bar.exe","43"\n', stderr=''),
                           SimpleNamespace(returncode=0, stdout='OK', stderr='')]
        self.assertEqual(cleaner.clean(['FOO.exe', 'missing.exe', 'svchost.exe']), [('FOO.exe', True, 'OK')])
        self.assertEqual(run.call_args_list[1].args[0], ['taskkill', '/IM', 'FOO.exe'])


if __name__ == '__main__':
    unittest.main()
