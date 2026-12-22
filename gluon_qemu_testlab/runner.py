"""Run Gluon package tests against an x86-64 image.

A test is a script in a package's ``tests/`` directory that holds a
``.gluon_tests`` marker. It runs when its own package is installed on
the image, plus any extra packages it declares in a
``# requires: <package>...`` comment line, where ``a|b`` means either
name will do. The installed set is read from a booted node, so the image
itself decides which tests apply.

Each test runs in its own process (pynet keeps global state), pynet slot
and ``<run-dir>/<test>/`` directory; two run at a time by default::

    gluon-qemu-testlab-run --search ../package --image gluon-x86-64.img.gz
"""

import argparse
import concurrent.futures
import gzip
import os
import queue
import re
import shutil
import subprocess
import sys
from pathlib import Path

from .pynet import SLOT_COUNT

MARKER = '.gluon_tests'
PACKAGES_MARKER = '--- packages ---'
LOG_TAIL = 200


def discover_tests(search):
    """Test scripts below the given directories. Only directories with a
    ``.gluon_tests`` marker count; packages ship unrelated tests/ too."""
    paths = set()
    for root in search:
        for marker in Path(root).rglob(MARKER):
            paths.update(p.resolve() for p in marker.parent.glob('*.py'))
    return sorted(paths)


def prepare_image(path):
    """Accept a .img or a .img.gz; a gzipped image is unpacked next to
    the archive and reused while it stays newer than it."""
    path = Path(path)
    if path.suffix != '.gz':
        return path

    unpacked = path.with_suffix('')
    if (not unpacked.exists()
            or unpacked.stat().st_mtime < path.stat().st_mtime):
        print(f'unpacking {path}', flush=True)
        with gzip.open(path, 'rb') as src, unpacked.open('wb') as dst:
            shutil.copyfileobj(src, dst)
    return unpacked


def required_packages(path):
    """Packages a test needs: the one owning it, plus its ``# requires:``.
    Each entry is a set of alternatives (``new-name|old-name``); naming
    the owning package in one replaces the implicit requirement."""
    path = Path(path)
    owner = path.parent.parent.name
    declared = []
    with path.open() as f:
        for line in f:
            match = re.match(r'#\s*requires:\s*(.+)', line)
            if match:
                declared = [set(token.split('|'))
                            for token in match.group(1).split()]
                break

    if any(owner in alternatives for alternatives in declared):
        return declared
    return [{owner}, *declared]


def expand_package_names(tokens):
    """apk reports "name-1.2-r3"; index both the full token and the name."""
    packages = set()
    for raw in tokens:
        token = raw.strip()
        if token:
            packages.add(token)
            packages.add(re.sub(r'-\d[^-]*(-r\d+)?$', '', token))
    return packages


def probe_packages(env, run_dir):
    """Boot a node and report what it has installed."""
    print('probing image for installed packages', flush=True)
    workdir = run_dir / '.probe'
    shutil.rmtree(workdir, ignore_errors=True)
    workdir.mkdir(parents=True)
    result = subprocess.run(
        [sys.executable, '-u', '-m', 'gluon_qemu_testlab.probe'],
        cwd=workdir, env=dict(env, PYNET_SLOT='0'),
        capture_output=True, text=True, check=False)

    if result.returncode != 0:
        sys.exit('probing the image failed:\n'
                 + result.stdout[-2000:] + result.stderr[-2000:])

    lines = result.stdout.splitlines()
    try:
        start = lines.index(PACKAGES_MARKER)
    except ValueError:
        sys.exit('probe produced no package list:\n' + result.stdout[-2000:])

    tokens = [line.strip() for line in lines[start + 1:] if line.strip()]
    print(f'image has {len(tokens)} packages', flush=True)
    return tokens


def installed_packages(env, image, run_dir):
    """The packages the image has installed, from a ``<image>.packages``
    cache next to it, or by booting a node when that is missing or older
    than the image."""
    cache = image.with_name(image.name + '.packages')
    if cache.exists() and cache.stat().st_mtime >= image.stat().st_mtime:
        print(f'using cached package list {cache}', flush=True)
        return expand_package_names(cache.read_text().split())

    tokens = probe_packages(env, run_dir)
    cache.write_text('\n'.join(tokens) + '\n')
    print(f'cached package list to {cache}', flush=True)
    return expand_package_names(tokens)


def print_log(path, lines=LOG_TAIL):
    """Print a failing test's output, indented. The node consoles stay
    in the test's directory."""
    try:
        content = path.read_text(errors='replace').splitlines()
    except OSError as err:
        print(f'    (no output: {err})', flush=True)
        return

    if not content:
        print('    (no output)', flush=True)
        return

    if len(content) > lines:
        print(f'    ... {len(content) - lines} earlier lines, see {path}')
        content = content[-lines:]
    for line in content:
        print('    | ' + line)
    print(flush=True)


def select_tests(parser, available, names):
    if not names:
        return available
    paths = []
    for name in names:
        matches = [p for p in available
                   if name in (p.stem, str(Path(name).resolve()))]
        if not matches and Path(name).is_file():
            matches = [Path(name).resolve()]
        if not matches:
            parser.error('no such test: ' + name)
        paths += matches
    return paths


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog='gluon-qemu-testlab-run',
        description='Run Gluon package tests against an x86-64 image.')
    parser.add_argument(
        '--image', default=os.environ.get('GLUON_IMAGE', 'image.img'),
        help='firmware image, .img or .img.gz'
        ' (default: $GLUON_IMAGE or ./image.img)')
    parser.add_argument(
        '--search', action='append', type=Path,
        help='directory to scan for .gluon_tests markers; repeatable'
        ' (default: the current directory)')
    parser.add_argument(
        '--run-dir', type=Path, default=Path('run'),
        help='where each test gets its directory (default: ./run)')
    parser.add_argument(
        '-j', '--jobs', type=int, default=2,
        help=f'tests to run concurrently (default: 2, max {SLOT_COUNT})')
    parser.add_argument('--all', action='store_true',
                        help='skip the probe and run every test')
    parser.add_argument('tests', nargs='*',
                        help='test names or paths (default: all applicable)')
    args = parser.parse_args(argv)
    if not 1 <= args.jobs <= SLOT_COUNT:
        parser.error(f'--jobs must be 1..{SLOT_COUNT}')
    return parser, args


def main(argv=None):
    parser, args = parse_args(argv)
    available = discover_tests(args.search or [Path()])
    paths = select_tests(parser, available, args.tests)
    run_dir = args.run_dir.resolve()

    image = prepare_image(args.image).resolve()
    env = dict(os.environ, GLUON_IMAGE=str(image))

    todo = []
    if args.all:
        todo = [(p.stem, p) for p in paths]
    else:
        packages = installed_packages(env, image, run_dir)
        for path in paths:
            missing = [alternatives for alternatives in required_packages(path)
                       if not alternatives & packages]
            if missing:
                lacks = ' '.join('|'.join(sorted(a)) for a in missing)
                print(f'~~~ {path.stem}: skipped ({lacks} not installed)',
                      flush=True)
                continue
            todo.append((path.stem, path))

    # A slot shifts the host ports pynet binds; the directory keeps
    # images, logs and ssh keys apart.
    slots = queue.Queue()
    for slot in range(args.jobs):
        slots.put(slot)

    def run_test(name, path):
        slot = slots.get()
        try:
            workdir = run_dir / name
            shutil.rmtree(workdir, ignore_errors=True)
            workdir.mkdir(parents=True)
            logfile = workdir / 'test.log'
            with logfile.open('wb') as log:
                rc = subprocess.run(  # noqa: S603
                    [sys.executable, '-u', str(path)], cwd=workdir,
                    env=dict(env, PYNET_SLOT=str(slot)),
                    stdout=log, stderr=subprocess.STDOUT,
                    check=False).returncode
            return name, rc, logfile
        finally:
            slots.put(slot)

    print(f'running {len(todo)} tests, {args.jobs} at a time', flush=True)
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(run_test, name, path) for name, path in todo]
        for future in concurrent.futures.as_completed(futures):
            name, rc, logfile = future.result()
            if rc != 0:
                print(f'!!! {name}: FAILED, node logs in '
                      f'{logfile.parent / "logs"}', flush=True)
                print_log(logfile)
                failed.append(name)
            else:
                print(f'=== {name}: ok', flush=True)

    if failed:
        print('failed tests: ' + ' '.join(failed))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
