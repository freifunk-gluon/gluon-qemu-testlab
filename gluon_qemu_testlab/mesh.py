"""Protocol- and topology-abstractions for mesh test scenarios.

Topologies come from the helpers below and the routing protocol is
detected on the running nodes, so a scenario runs unchanged on every
protocol the rig knows. Only batman-adv is wired up; another protocol
plugs into the tables and branches below.
"""

import atexit
import os
import subprocess
import sys
import tempfile
import time
from itertools import pairwise
from pathlib import Path

from .pynet import (
    SLOT,
    CommandError,
    Node,
    TestlabError,
    connect,
    find_program,
)

__all__ = [
    'CONVERGENCE_TIMEOUT',
    'DNS_NAME',
    'PROTOCOLS',
    'RESPONDD_MAXDELAY',
    'V4_TARGET',
    'V6_TARGET',
    'CaptureError',
    'CaptureReadError',
    'Client',
    'ClientAddressError',
    'ClientError',
    'MeshDeviceError',
    'MeshError',
    'MissingTapError',
    'ProtocolDetectionError',
    'RootRequiredError',
    'UnsupportedProtocolError',
    'as_mesh_vpn',
    'attach_client',
    'capture_while',
    'chain',
    'dump_firewall',
    'flood_multicast',
    'full_mesh',
    'mesh_dev',
    'mesh_tx',
    'node_addr',
    'pair',
    'ping',
    'proto',
    'reaches_internet',
    'resolves_dns',
    'respondd_dev',
    'respondd_query',
    'send_from',
    'uplink_routable',
    'wait_all_connected',
    'wait_connected',
    'wait_neighbours',
    'wait_uplink',
]

#: Routing protocols the rig knows how to drive.
PROTOCOLS = ('batman-adv',)

#: How long a protocol may take to converge, in seconds.
CONVERGENCE_TIMEOUT = {'batman-adv': 180}

_DETECT = {
    'batman-adv': 'batctl',
}

IPV4 = 4
IPV6 = 6


class MeshError(TestlabError):
    """Base class for mesh helper errors."""


class ProtocolDetectionError(MeshError):
    def __str__(self):
        return 'could not detect mesh routing protocol'


class UnsupportedProtocolError(MeshError):
    def __init__(self, protocol, capability=None):
        self.protocol = protocol
        self.capability = capability
        super().__init__(protocol, capability)

    def __str__(self):
        if self.capability is None:
            return f'unsupported mesh routing protocol: {self.protocol}'
        return f'no {self.capability} known for {self.protocol}'


class MeshDeviceError(MeshError):
    def __str__(self):
        return 'node has no mesh-facing device'


class CaptureError(MeshError):
    def __init__(self, status, stderr):
        self.status = status
        self.stderr = stderr
        super().__init__(status, stderr)

    def __str__(self):
        return f'tcpdump failed ({self.status}): {self.stderr}'


class CaptureReadError(MeshError):
    def __init__(self, stderr):
        self.stderr = stderr
        super().__init__(stderr)

    def __str__(self):
        return f'tcpdump failed to read capture: {self.stderr}'


class ClientError(MeshError):
    """Attached client setup or operation failed."""


class RootRequiredError(ClientError):
    def __str__(self):
        return 'client taps require running the scenario as root'


class MissingTapError(ClientError):
    def __init__(self, ifname):
        self.ifname = ifname
        super().__init__(ifname)

    def __str__(self):
        return (f'client tap {self.ifname} does not exist; '
                'call start() before Client.move_to()')


class ClientAddressError(ClientError):
    def __init__(self, hostname):
        self.hostname = hostname
        super().__init__(hostname)

    def __str__(self):
        return f'client got no SLAAC address on {self.hostname}'


# --- topologies ---

def pair(lab=None):
    """Two directly connected nodes."""
    a, b = Node(lab=lab), Node(lab=lab)
    connect(a, b)
    return a, b


def chain(n, lab=None):
    """n nodes connected in a line: 1 - 2 - ... - n."""
    nodes = [Node(lab=lab) for _ in range(n)]
    for x, y in pairwise(nodes):
        connect(x, y)
    return nodes


def full_mesh(n, lab=None):
    """n nodes, every pair directly connected."""
    nodes = [Node(lab=lab) for _ in range(n)]
    for i, x in enumerate(nodes):
        for y in nodes[i + 1:]:
            connect(x, y)
    return nodes


# --- protocol abstractions ---

def proto(node):
    """Routing protocol of the image, detected once on a running node."""
    lab = node.lab
    if lab.protocol is None:
        for name, binary in _DETECT.items():
            status, _ = node.execute('which ' + binary)
            if status == 0:
                lab.protocol = name
                break
        else:
            raise ProtocolDetectionError()
        node.dbg('detected mesh protocol: ' + lab.protocol)
    return lab.protocol


def wait_neighbours(node, count):
    """Wait until the routing protocol on node sees >= count neighbours."""
    cmds = {
        'batman-adv': f'[ "$(batctl n -H | grep -c .)" -ge {count} ]',
    }
    node.wait_until_succeeds(cmds[proto(node)])


def node_addr(node):
    """An address of node reachable over the mesh."""
    p = proto(node)
    if p == 'batman-adv':
        return node.hostname  # pynet's /etc/hosts entries
    raise UnsupportedProtocolError(p, 'node address')


def wait_connected(frm, to):
    """Wait until frm knows to at the routing layer, at any hop count -
    for batman-adv, an originator entry for its mesh address."""
    p = proto(frm)
    timeout = CONVERGENCE_TIMEOUT[p]
    if p == 'batman-adv':
        mac = to.succeed('cat /sys/class/net/primary0/address')
        frm.wait_until_succeeds(f"batctl o -H | grep -q '{mac}'", timeout)
    else:
        raise UnsupportedProtocolError(p, 'route check')


def wait_all_connected(nodes):
    """Wait until every node knows every other node."""
    for a in nodes:
        for b in nodes:
            if a is not b:
                wait_connected(a, b)


def ping(frm, to, count=5):
    """Ping one node from another over the mesh, retrying until it
    works or the protocol's convergence budget runs out."""
    frm.wait_until_succeeds(f'ping -c {count} {node_addr(to)}',
                            CONVERGENCE_TIMEOUT[proto(frm)])


# --- uplink / internet ---

#: IPv4 internet reachability target (``GLUON_TEST_V4_TARGET``).
V4_TARGET = os.environ.get('GLUON_TEST_V4_TARGET', '1.1.1.1')

#: IPv6 internet reachability target (``GLUON_TEST_V6_TARGET``).
V6_TARGET = os.environ.get('GLUON_TEST_V6_TARGET', '2606:4700:4700::1111')

#: Name used to check DNS resolution (``GLUON_TEST_DNS_NAME``).
DNS_NAME = os.environ.get('GLUON_TEST_DNS_NAME', 'one.one.one.one')


def wait_uplink(node, family=IPV6):
    """Wait until the node's uplink has an address and a default route."""
    if family == IPV4:
        node.wait_until_succeeds('ip -4 addr show dev br-wan | grep -q "inet "')
        node.wait_until_succeeds(
            'ip -4 route show table all | grep "^default" | grep -q br-wan')
    else:
        # any non-link-local address counts; QEMU's user networking
        # hands out fec0::/64
        node.wait_until_succeeds(
            'ip -6 addr show dev br-wan | grep inet6 | grep -qv fe80')
        # gluon keeps uplink routes in a separate policy table
        node.wait_until_succeeds(
            'ip -6 route show table all | grep "^default" | grep -q br-wan')


def uplink_routable(node, family=IPV6):
    """True if the uplink has an address usable as source for global
    traffic. Private IPv4 works through the upstream NAT; the deprecated
    fec0::/64 from QEMU's user networking is never picked as a source."""
    if family == IPV4:
        cmd = 'ip -4 addr show dev br-wan | grep -q "inet "'
    else:
        cmd = 'ip -6 addr show dev br-wan | grep -qE "inet6 [23]"'
    status, _ = node.execute(cmd)
    return status == 0


def reaches_internet(node, family=IPV6, target=None):
    """True if the node can reach the given address off-mesh."""
    target = target or (V4_TARGET if family == IPV4 else V6_TARGET)
    status, _ = node.execute(f'ping -{family} -c 3 -W 5 {target}')
    return status == 0


def resolves_dns(node, name=None):
    """True if the node's own resolver answers for a name."""
    status, _ = node.execute(f'nslookup {name or DNS_NAME} >/dev/null')
    return status == 0


def as_mesh_vpn(cmd):
    """Run a command as the gluon-mesh-vpn group, the only one whose DNS
    is redirected to gluon-wan-dnsmasq. The node has no su or setpriv,
    but start-stop-daemon can change the group."""
    program, _, arguments = cmd.partition(' ')
    return ('start-stop-daemon -S -c :gluon-mesh-vpn '
            f'-x "$(which {program})" -- {arguments}')


# --- respondd ---

def respondd_dev(node):
    """The device respondd serves the site-local group on:
    /lib/gluon/respondd/client.dev names a uci interface, resolved to a
    device the way gluon-respondd's init does."""
    return node.succeed(
        'ubus call network.interface dump | jsonfilter -e '
        '"@.interface[@.interface=\'$(cat /lib/gluon/respondd/client.dev)\''
        ' && @.up=true].device"').strip()


# gluon-respondd spreads replies over up to 10 s (-t 10);
# gluon-neighbour-info's default 3 s timeout would lose most of them.
RESPONDD_MAXDELAY = 10


def respondd_query(
        dev, request='nodeinfo', count=2, timeout=RESPONDD_MAXDELAY + 5):
    """Command querying the mesh-wide respondd group ff05::2:1001;
    ff02::2:1001 on the mesh devices only reaches direct neighbours."""
    return (f'gluon-neighbour-info -d ff05::2:1001 -p 1001 -r {request}'
            f' -i {dev} -c {count} -t {timeout}')


# --- firewall ---

def send_from(client, scapy_expr):
    """Send a crafted packet from a client's namespace. scapy_expr runs
    with scapy.all imported and IFACE bound to the client's interface,
    under sys.executable: 'python3' may lack scapy under sudo or outside
    a virtualenv."""
    prog = (f'from scapy.all import *\nIFACE={client.at.if_client!r}\n'
            f'{scapy_expr}\n')
    return client.run([sys.executable, '-c', prog])


def capture_while(client, pcap_filter, action, seconds=4):
    """Capture on a client's interface while action() runs, and return
    the number of matching packets that arrived."""
    ip = find_program('ip')
    tcpdump = find_program('tcpdump')
    with tempfile.TemporaryDirectory(prefix='gluon-qemu-pcap-') as tmpdir:
        pcap = Path(tmpdir) / 'capture.pcap'
        proc = subprocess.Popen(  # noqa: S603
            [ip, 'netns', 'exec', client.netns, tcpdump, '-p', '-U',
             '-i', client.at.if_client, '-w', str(pcap), pcap_filter],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            time.sleep(1.5)  # let tcpdump attach before anything is sent
            action()
            time.sleep(seconds)
        finally:
            proc.terminate()
            _, err = proc.communicate()
        if proc.returncode not in (0, -15):
            raise CaptureError(proc.returncode, err.decode(errors='replace'))
        res = subprocess.run(  # noqa: S603
            [tcpdump, '-nn', '-r', str(pcap)],
            capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise CaptureReadError(res.stderr)
        return len([line for line in res.stdout.splitlines() if line.strip()])


def mesh_dev(node):
    """The device a client frame crosses into the mesh: bat0 on
    batman-adv, otherwise the mesh interfaces themselves."""
    _, out = node.execute(
        'for d in bat0 $(gluon-list-mesh-interfaces); do'
        ' [ -e /sys/class/net/$d ] && echo $d && break; done')
    dev = out.strip()
    if not dev:
        raise MeshDeviceError()
    return dev


def mesh_tx(node, dev=None):
    """Frames the client bridge handed to the mesh-facing device:
    tx_packets plus tx_dropped, since batman-adv drops multicast nobody
    joined, which says nothing about the firewall. Together they move
    for exactly the frames the bridge firewall let out."""
    dev = dev or mesh_dev(node)
    _, out = node.execute(
        f'cd /sys/class/net/{dev}/statistics'
        ' && cat tx_packets tx_dropped')
    return sum(int(v) for v in out.split())


def flood_multicast(node):
    """Disable multicast snooping on br-client: otherwise frames to a
    group nothing has joined are dropped before the firewall sees them,
    which looks exactly like a firewall drop."""
    node.succeed('echo 0 > /sys/class/net/br-client/bridge/multicast_snooping')


def dump_firewall(node):
    """The ebtables tables plus fw3's ip6tables rules, also written to
    the node log."""
    # ebtables-tiny is installed under either name
    ebtables_filter = ('ebtables -t filter -L 2>/dev/null'
                       ' || ebtables-tiny -t filter -L 2>/dev/null')
    ebtables_nat = ('ebtables -t nat -L 2>/dev/null'
                    ' || ebtables-tiny -t nat -L 2>/dev/null')
    parts = []
    for label, cmd in (
        ('ebtables-filter', ebtables_filter),
        ('ebtables-nat', ebtables_nat),
        ('ip6tables', 'ip6tables -L -n 2>/dev/null'),
    ):
        _, out = node.execute(cmd)
        if out.strip():
            parts.append(f'### {label}\n{out}')
    dump = '\n'.join(parts)
    node.dbg('firewall dump:\n' + dump)
    return dump


# --- attached clients ---

def attach_client(node):
    """Give node a host tap on its client interface, so a Client can
    attach to it. Must be called before start(); requires root."""
    if os.geteuid() != 0:
        raise RootRequiredError()
    node.client_tap = True


class Client:
    """A simulated client in its own network namespace.

    move_to(node) brings the client (one MAC, one SLAAC address) up
    behind that node, like a device roaming through the mesh. The node
    taps exist only after start(); nodes passed to the constructor are
    attached as soon as their taps are available, and move_to(node)
    raises if called before start().
    """

    _count = 0

    def __init__(self, *nodes):
        Client._count += 1
        # Carries the slot like the client tap; the cleanup below would
        # otherwise delete a parallel run's namespace.
        self.netns = f'testclient{SLOT}_{Client._count}'
        self.mac = f'02:00:00:00:{Client._count:02x}:01'
        self.at = None
        self._attached = set()
        self._closed = False

        ip = find_program('ip')
        _clients.append(self)
        try:
            self._host([ip, 'netns', 'del', self.netns], check=False)
            self._host([ip, 'netns', 'add', self.netns])
            self.run([ip, 'link', 'set', 'lo', 'up'])
            for node in nodes:
                if self._tap_exists(node):
                    self._attach(node)
        except BaseException:
            self.close()
            raise

    def _host(self, args, check=True):
        res = subprocess.run(  # noqa: S603
            args, capture_output=True, text=True, check=False)
        if check and res.returncode != 0:
            # CalledProcessError hides captured stderr; include it
            raise CommandError(
                ' '.join(str(arg) for arg in args), res.returncode,
                res.stdout + res.stderr)
        return res.stdout

    def run(self, cmd, check=True):
        """Run a command in the client's network namespace. ``cmd`` is
        either an argv sequence or a shell command string."""
        ip = find_program('ip')
        if isinstance(cmd, str):
            args = [find_program('bash'), '-c', cmd]
        else:
            args = [str(part) for part in cmd]
        return self._host(
            [ip, 'netns', 'exec', self.netns, *args], check=check)

    def _tap_exists(self, node):
        res = subprocess.run(  # noqa: S603
            [find_program('ip'), 'link', 'show', 'dev', node.if_client],
            capture_output=True, text=True, check=False)
        return res.returncode == 0

    def _attach(self, node):
        if node in self._attached:
            return
        if not self._tap_exists(node):
            raise MissingTapError(node.if_client)
        ip = find_program('ip')
        self._host(
            [ip, 'link', 'set', node.if_client, 'netns', self.netns])
        self._attached.add(node)

    def move_to(self, node):
        """Bring the client up behind a node, keeping its MAC and
        address, which makes the move a roam."""
        ip = find_program('ip')
        if self.at is not None:
            self.run([ip, '-6', 'addr', 'flush', 'dev', self.at.if_client])
            self.run([ip, 'link', 'set', self.at.if_client, 'down'])

        self._attach(node)
        tap = node.if_client
        self.run([ip, 'link', 'set', tap, 'address', self.mac, 'down'])
        self.run([ip, 'link', 'set', tap, 'up'])
        self.at = node

    def wait_addr(self, timeout=60):
        """Wait for the SLAAC address on the current node's tap."""
        ip = find_program('ip')
        for _ in range(timeout):
            out = self.run(
                [ip, '-6', 'addr', 'show', 'dev', self.at.if_client,
                 'scope', 'global'])
            for raw_line in out.split('\n'):
                line = raw_line.strip()
                if line.startswith('inet6 ') and 'tentative' not in line:
                    return line.split()[1].split('/')[0]
            time.sleep(1)
        raise ClientAddressError(self.at.hostname)

    def succeed(self, cmd):
        """Run a command in the client's network namespace."""
        return self.run(cmd)

    def close(self):
        """Delete the client's network namespace."""
        if self._closed:
            return
        self._closed = True
        ip = find_program('ip')
        self._host([ip, 'netns', 'del', self.netns], check=False)


_clients = []


@atexit.register
def _close_clients():
    for client in _clients:
        client.close()
