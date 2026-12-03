import unittest

from awecybersearch.process_inventory import parse_linux_proc_stat, parse_windows_tasklist, summarize_processes


class ProcessInventoryTests(unittest.TestCase):
    def test_linux_parser_uses_pid_and_comm_without_command_line(self):
        # comm is enclosed in parentheses and may itself contain spaces.
        parsed = parse_linux_proc_stat("321 (worker process) S 1 0 0")
        self.assertEqual(parsed, (321, "worker process"))

    def test_linux_parser_rejects_malformed_rows(self):
        self.assertIsNone(parse_linux_proc_stat("not a process row"))

    def test_windows_tasklist_csv_parser(self):
        rows = '"Image Name","PID","Session Name","Session#","Mem Usage"\n"explorer.exe","100","Console","1","50,000 K"\n'
        self.assertEqual(parse_windows_tasklist(rows), [(100, "explorer.exe")])

    def test_summary_is_bounded_and_does_not_expose_arguments(self):
        processes = [(i, "worker.exe") for i in range(1, 100)]
        finding = summarize_processes(processes)
        self.assertIn("99 process(es)", finding.evidence)
        self.assertLessEqual(len(finding.evidence), 3000)
        self.assertNotIn("--token", finding.evidence)


if __name__ == "__main__":
    unittest.main()
