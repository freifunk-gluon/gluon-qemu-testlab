import asyncio
import os
import pathlib
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from gluon_qemu_testlab import mesh, pynet
from gluon_qemu_testlab.pynet import Node, connect, retry


class DriverTest(unittest.TestCase):

    def setUp(self):
        self.lab = pynet.Lab()

    def test_start_resolves_qemu_before_launch(self):
        lab = pynet.Lab()
        lab.prepare_workdir = lambda: None
        lab.parse_args = lambda: types.SimpleNamespace(
            use_tmp_workdir=False,
            run_tests_on_existing_instance=False,
            run_forever=False,
        )

        def fake_find(name):
            raise pynet.ProgramNotFoundError(name)

        with (
            mock.patch.object(pynet, 'find_program', side_effect=fake_find),
            self.assertRaises(pynet.ProgramNotFoundError),
        ):
            lab.start()
        self.assertEqual(lab.config_tasks, [])
        self.assertEqual(lab.qemu_tasks, [])
        self.assertEqual(lab.reader_tasks, [])

    def test_background_failure_cancels_configuration(self):
        lab = pynet.Lab()
        lab.loop = asyncio.new_event_loop()
        lab.config_done = asyncio.Event()

        async def fail():
            await asyncio.sleep(0)
            program = 'qemu-system-x86_64'
            raise pynet.ProgramNotFoundError(program)

        async def wait_forever():
            await lab.config_done.wait()

        lab.config_tasks = [lab.loop.create_task(wait_forever())]
        lab.qemu_tasks = [lab.loop.create_task(fail())]
        lab.reader_tasks = [lab.loop.create_task(wait_forever())]
        try:
            with self.assertRaises(pynet.ProgramNotFoundError):
                lab.wait_for_configuration()
            for task in (*lab.config_tasks, *lab.reader_tasks):
                self.assertTrue(task.cancelled())
        finally:
            lab.loop.close()

    def test_terminate_node_closes_pty_fds(self):
        lab = pynet.Lab()
        master, slave = os.pipe()
        lab.masters[1] = master
        lab.slaves[1] = slave

        class FakeProcess:
            terminated = False

            def terminate(self):
                os.fstat(master)
                os.fstat(slave)
                self.terminated = True

        process = FakeProcess()
        lab.terminate_node(1, process)
        self.assertTrue(process.terminated)
        for fd in (master, slave):
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertNotIn(1, lab.masters)
        self.assertNotIn(1, lab.slaves)

    def test_uci_quoting_and_secret_validation(self):
        node = Node(lab=self.lab)
        node.uci_set('wireless', 'wlan0', 'ssid', "foo'bar")
        self.assertEqual(
            node.uci_sets[-1],
            "uci set wireless.wlan0.ssid='foo'\"'\"'bar'")
        node.set_domain('test')
        self.assertIn('uci set gluon.core.domain=test', node.uci_sets)
        with self.assertRaises(pynet.FastdSecretError):
            node.set_fastd_secret('not-hex')
        node.set_fastd_secret('0' * pynet.FASTD_SECRET_LENGTH)
        self.assertIn(
            'uci set fastd.mesh_vpn.secret=' + '0' * pynet.FASTD_SECRET_LENGTH,
            node.uci_sets)

    def test_topology_and_limits(self):
        a, b = mesh.pair(lab=self.lab)
        self.assertEqual([a.hostname, b.hostname], ['node1', 'node2'])
        self.assertEqual(a.mesh_links[0][3], pynet.MESH_PORT_BASE + 1)

        self.lab = pynet.Lab()
        nodes = mesh.chain(3, lab=self.lab)
        self.assertEqual([n.hostname for n in nodes],
                         ['node1', 'node2', 'node3'])

        self.lab = pynet.Lab()
        nodes = [Node(lab=self.lab) for _ in range(pynet.MAX_NODES)]
        self.assertEqual(nodes[-1].id, pynet.MAX_NODES)
        with self.assertRaises(pynet.NodeLimitError):
            Node(lab=self.lab)

        self.lab = pynet.Lab()
        a = Node(lab=self.lab)
        b = Node(lab=self.lab)
        for _ in range(pynet.MAX_LINKS):
            connect(a, b)
        with self.assertRaises(pynet.LinkLimitError):
            connect(a, b)

    def test_mesh_iface_macs_are_complete(self):
        a, _ = mesh.pair(lab=self.lab)
        args = pynet.build_mesh_ifaces(a, pynet.HOST_ID, 'virtio-net-pci')
        macs = [opt.removeprefix('mac=') for arg in args
                for opt in arg.split(',') if opt.startswith('mac=')]
        self.assertEqual(len(macs), 1)
        self.assertRegex(macs[0], r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')

    def test_discard_artifacts_keeps_placeholders(self):
        with tempfile.TemporaryDirectory() as workdir:
            root = pathlib.Path(workdir)
            lab = pynet.Lab(workdir=root)
            for sub in ('images', 'ssh', 'ptys', 'logs'):
                (root / sub).mkdir()
            for rel in ('images/.keep', 'images/01.img', 'ssh/.keep',
                        'ssh/id_ed25519.key', 'ssh/id_ed25519.key.pub',
                        'ptys/.keep', 'logs/node1.log'):
                (root / rel).touch()
            (root / 'ssh' / 'node1.sh').symlink_to('../scripts/ssh.sh')
            (root / 'ptys' / 'node1').symlink_to('/dev/null')

            lab.discard_artifacts()

            for rel in ('images/.keep', 'ssh/.keep', 'ptys/.keep',
                        'logs/node1.log'):
                self.assertTrue((root / rel).exists(), rel)
            self.assertTrue((root / 'ssh' / 'node1.sh').is_symlink())
            for rel in ('images/01.img', 'ssh/id_ed25519.key',
                        'ssh/id_ed25519.key.pub'):
                self.assertFalse((root / rel).exists(), rel)
            self.assertFalse((root / 'ptys' / 'node1').is_symlink())


class MeshClientTest(unittest.TestCase):

    def test_client_init_cleans_namespace_after_failure(self):
        old_count = mesh.Client._count
        old_clients = list(mesh._clients)
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            failed = 'lo' in args
            return subprocess.CompletedProcess(
                args, 1 if failed else 0, '', 'fail' if failed else '')

        try:
            with (
                mock.patch.object(mesh, 'find_program',
                                  return_value='/sbin/ip'),
                mock.patch.object(mesh.subprocess, 'run',
                                  side_effect=fake_run),
                self.assertRaises(pynet.CommandError),
            ):
                mesh.Client()
        finally:
            mesh.Client._count = old_count
            mesh._clients[:] = old_clients
        self.assertEqual(calls[1][:3], ['/sbin/ip', 'netns', 'add'])
        self.assertIn('lo', calls[-2])
        self.assertEqual(calls[-1][:3], ['/sbin/ip', 'netns', 'del'])


class AsyncDriverTest(unittest.IsolatedAsyncioTestCase):

    async def test_qemu_spawn_failure_closes_pty(self):
        lab = pynet.Lab()
        node = Node(lab=lab)
        master, slave = os.pipe()
        lab.prepare_qemu = lambda image_file, n: (
            ['fake-qemu'], master, slave)

        async def fake_spawn(*args, **kwargs):
            message = 'spawn failed'
            raise OSError(message)

        with (
            mock.patch.object(pynet.asyncio, 'create_subprocess_exec',
                              new=fake_spawn),
            self.assertRaises(OSError),
        ):
            await lab.gen_qemu_call('image.img', node)
        for fd in (master, slave):
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertNotIn(node.id, lab.masters)
        self.assertNotIn(node.id, lab.slaves)

    async def test_wait_bash_cmd_checks_status_and_timeout(self):
        with self.assertRaises(pynet.CommandError) as cm:
            await pynet.wait_bash_cmd('exit 3')
        self.assertEqual(cm.exception.status, 3)
        self.assertIn('failed (3)', str(cm.exception))
        with self.assertRaises(pynet.CommandTimeout):
            await pynet.wait_bash_cmd('sleep 5', timeout=0.05)
        await pynet.wait_bash_cmd('true')

    async def test_wait_for_timeout(self):
        class FakeNode:
            id = 4242
            hostname = 'fakenode'

        lab = pynet.Lab()
        lab.stdout_buffers[FakeNode.id] = b'hello'
        await lab.wait_for(FakeNode(), 'hello', timeout=1)
        with self.assertRaises(pynet.ConsoleTimeout):
            await lab.wait_for(FakeNode(), 'missing', timeout=0.05)

    async def test_retry_bounds_wall_clock(self):
        with self.assertRaises(pynet.TestTimeoutError):
            retry(lambda last: False, timeout=0.05)


if __name__ == '__main__':
    unittest.main()
