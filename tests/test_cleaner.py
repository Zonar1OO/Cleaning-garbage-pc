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

    @patch('cleaner.log_event')
    @patch('cleaner.run_hidden')
    def test_only_selected_running_names_are_closed(self, run, log):
        run.side_effect = [SimpleNamespace(returncode=0, stdout='"foo.exe","42"\n"bar.exe","43"\n', stderr=''),
                           SimpleNamespace(returncode=0, stdout='OK', stderr='')]
        self.assertEqual(cleaner.clean(['FOO.exe', 'missing.exe', 'svchost.exe']), [('FOO.exe', True, 'OK')])
        self.assertEqual(run.call_args_list[1].args[0], ['taskkill', '/IM', 'FOO.exe'])

class NewFeaturesTests(unittest.TestCase):
    def test_startup_scan_is_limited_to_known_executable_at_start(self):
        commands = [r'"C:\Program Files\Steam\Steam.exe" -silent',
                    r'C:\Apps\Discord.exe --startup',
                    r'"C:\Windows\System32\cmd.exe" /c steam.exe',
                    r'"C:\Apps\MsMpEng.exe"', r'"C:\Apps\Unknown.exe"',
                    r'"C:\Apps\Steam.exe" -silent']
        self.assertEqual(cleaner.startup_candidates_from_commands(commands), ['discord.exe', 'steam.exe'])

    def test_startup_is_opt_in_and_old_settings_are_compatible(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_text('{"processes": [], "interval": 60, "enabled": true}', encoding='utf-8')
            with patch('cleaner.config_path', return_value=path):
                config = cleaner.load_config()
            self.assertFalse(config['startup_cleanup'])
            self.assertEqual(config['startup_processes'], [])
            self.assertTrue(config['enabled'])

    def test_invalid_startup_candidate_is_rejected(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_text('{"startup_cleanup": true, "startup_processes": ["msmpeng.exe"]}', encoding='utf-8')
            with patch('cleaner.config_path', return_value=path):
                self.assertFalse(cleaner.load_config()['startup_cleanup'])

    @patch('cleaner.log_event')
    @patch('cleaner.available_memory', side_effect=[100000000, 105242880])
    @patch('cleaner.run_hidden')
    def test_memory_change_and_log(self, run, memory, log):
        run.side_effect = [SimpleNamespace(returncode=0, stdout='"steam.exe","42"\n', stderr=''),
                           SimpleNamespace(returncode=0, stdout='OK', stderr='')]
        cleaner.clean(['steam.exe'])
        self.assertEqual(cleaner.LAST_MEMORY_CHANGE, 5242880)
        self.assertIn('+5.0', cleaner.memory_text(cleaner.LAST_MEMORY_CHANGE))
        self.assertEqual(log.call_count, 2)

    def test_startup_command_marks_actual_logon(self):
        self.assertIn('--startup', cleaner.startup_command())
        self.assertNotIn('--startup', cleaner.worker_args())


if __name__ == '__main__':
    unittest.main()
