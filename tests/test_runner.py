import gzip
import tempfile
import unittest
from pathlib import Path

from gluon_qemu_testlab import runner


class RunnerTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def make_test(self, package, name, text=''):
        tests = self.root / package / 'tests'
        tests.mkdir(parents=True, exist_ok=True)
        (tests / runner.MARKER).touch()
        path = tests / name
        path.write_text(text)
        return path.resolve()

    def test_discovery_needs_marker(self):
        found = self.make_test('gluon-core', 'connect_two.py')
        unmarked = self.root / 'upstream' / 'tests'
        unmarked.mkdir(parents=True)
        (unmarked / 'unrelated.py').touch()
        self.assertEqual(runner.discover_tests([self.root]), [found])

    def test_required_packages(self):
        implicit = self.make_test('gluon-core', 'a.py', '# requires: x|y z\n')
        self.assertEqual(runner.required_packages(implicit),
                         [{'gluon-core'}, {'x', 'y'}, {'z'}])
        renamed = self.make_test('gluon-new', 'b.py',
                                 '# requires: gluon-new|gluon-old\n')
        self.assertEqual(runner.required_packages(renamed),
                         [{'gluon-new', 'gluon-old'}])

    def test_expand_package_names(self):
        self.assertEqual(runner.expand_package_names(['busybox-1.36.1-r3']),
                         {'busybox-1.36.1-r3', 'busybox'})
        self.assertEqual(runner.expand_package_names(['gluon-core', '']),
                         {'gluon-core'})

    def test_prepare_image_unpacks_gzip(self):
        archive = self.root / 'gluon.img.gz'
        with gzip.open(archive, 'wb') as f:
            f.write(b'image')
        image = runner.prepare_image(archive)
        self.assertEqual(image, self.root / 'gluon.img')
        self.assertEqual(image.read_bytes(), b'image')
        plain = self.root / 'plain.img'
        self.assertEqual(runner.prepare_image(plain), plain)

    def test_select_tests_by_name(self):
        path = self.make_test('gluon-core', 'connect_two.py')
        parser, _ = runner.parse_args([])
        self.assertEqual(
            runner.select_tests(parser, [path], ['connect_two']), [path])
        with self.assertRaises(SystemExit):
            runner.select_tests(parser, [path], ['missing'])

    def test_jobs_bounded_by_slots(self):
        with self.assertRaises(SystemExit):
            runner.parse_args(['-j', str(runner.SLOT_COUNT + 1)])


if __name__ == '__main__':
    unittest.main()
