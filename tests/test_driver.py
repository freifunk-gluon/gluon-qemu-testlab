import pathlib
import tempfile
import unittest

from gluon_qemu_testlab import mesh, pynet
from gluon_qemu_testlab.pynet import Node, connect, retry


class DriverTest(unittest.TestCase):

    def setUp(self):
        self.lab = pynet.Lab()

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


class AsyncDriverTest(unittest.IsolatedAsyncioTestCase):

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
