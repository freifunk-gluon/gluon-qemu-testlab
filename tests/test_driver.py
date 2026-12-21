import os
import pathlib
import tempfile
import unittest

import gluon_qemu_testlab.pynet as pynet
from gluon_qemu_testlab import mesh
from gluon_qemu_testlab.pynet import Node, connect, retry


class DriverTest(unittest.TestCase):

    def setUp(self):
        self._max_id = Node.max_id
        self._max_port = Node.max_port
        self._all_nodes = list(Node.all_nodes)
        self._workdir = pynet.workdir

    def tearDown(self):
        Node.max_id = self._max_id
        Node.max_port = self._max_port
        Node.all_nodes[:] = self._all_nodes
        pynet.workdir = self._workdir

    def reset_nodes(self):
        Node.max_id = 0
        Node.max_port = pynet.MESH_PORT_BASE
        Node.all_nodes[:] = []

    def test_uci_quoting_and_secret_validation(self):
        node = Node()
        node.uci_set('wireless', 'wlan0', 'ssid', "foo'bar")
        self.assertEqual(
            node.uci_sets[-1],
            "uci set wireless.wlan0.ssid='foo'\"'\"'bar'")
        node.set_domain('test')
        self.assertIn('uci set gluon.core.domain=test', node.uci_sets)
        with self.assertRaises(ValueError):
            node.set_fastd_secret('not-hex')
        node.set_fastd_secret('0' * 64)
        self.assertIn(
            'uci set fastd.mesh_vpn.secret=' + '0' * 64,
            node.uci_sets)

    def test_topology_and_limits(self):
        self.reset_nodes()
        a, b = mesh.pair()
        self.assertEqual([a.hostname, b.hostname], ['node1', 'node2'])
        self.assertEqual(a.mesh_links[0][3], pynet.MESH_PORT_BASE + 1)
        self.reset_nodes()
        nodes = mesh.chain(3)
        self.assertEqual([n.hostname for n in nodes],
            ['node1', 'node2', 'node3'])

        self.reset_nodes()
        Node.max_id = 99
        with self.assertRaises(ValueError):
            Node()

        self.reset_nodes()
        a = Node()
        b = Node()
        Node.max_port = pynet.MESH_PORT_BASE + 499
        with self.assertRaises(ValueError):
            connect(a, b)

    def test_discard_artifacts_keeps_placeholders(self):
        with tempfile.TemporaryDirectory() as workdir:
            pynet.workdir = workdir
            for sub in ('images', 'ssh', 'ptys', 'logs'):
                os.makedirs(os.path.join(workdir, sub))
            for rel in ('images/.keep', 'images/01.img', 'ssh/.keep',
                    'ssh/id_ed25519.key', 'ssh/id_ed25519.key.pub',
                    'ptys/.keep', 'logs/node1.log'):
                pathlib.Path(workdir, rel).touch()
            pathlib.Path(workdir, 'ssh', 'node1.sh').symlink_to('../scripts/ssh.sh')
            pathlib.Path(workdir, 'ptys', 'node1').symlink_to('/dev/null')

            pynet.discard_artifacts()

            for rel in ('images/.keep', 'ssh/.keep', 'ptys/.keep',
                    'logs/node1.log'):
                self.assertTrue(pathlib.Path(workdir, rel).exists(), rel)
            self.assertTrue(
                pathlib.Path(workdir, 'ssh', 'node1.sh').is_symlink())
            for rel in ('images/01.img', 'ssh/id_ed25519.key',
                    'ssh/id_ed25519.key.pub'):
                self.assertFalse(pathlib.Path(workdir, rel).exists(), rel)
            self.assertFalse(pathlib.Path(workdir, 'ptys', 'node1').is_symlink())


class AsyncDriverTest(unittest.IsolatedAsyncioTestCase):

    async def test_wait_bash_cmd_checks_status_and_timeout(self):
        with self.assertRaises(Exception) as cm:
            await pynet.wait_bash_cmd('exit 3')
        self.assertIn('failed (3)', str(cm.exception))
        with self.assertRaises(TimeoutError):
            await pynet.wait_bash_cmd('sleep 5', timeout=0.05)
        await pynet.wait_bash_cmd('true')

    async def test_wait_for_timeout(self):
        class FakeNode:
            id = 4242
            hostname = 'fakenode'

        pynet.stdout_buffers[FakeNode.id] = b'hello'
        try:
            await pynet.wait_for(FakeNode(), 'hello', timeout=1)
            with self.assertRaises(TimeoutError):
                await pynet.wait_for(FakeNode(), 'missing', timeout=0.05)
        finally:
            pynet.stdout_buffers.pop(FakeNode.id, None)

    async def test_retry_bounds_wall_clock(self):
        with self.assertRaises(Exception):
            retry(lambda last: False, timeout=0.05)


if __name__ == '__main__':
    unittest.main()
