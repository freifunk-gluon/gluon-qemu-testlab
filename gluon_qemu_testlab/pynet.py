import argparse
import asyncio
import atexit
import contextlib
import ipaddress
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import asyncssh

image = os.environ.get('GLUON_IMAGE', 'image.img')

# Each parallel run picks a slot that shifts every host port it binds;
# per-run files are kept apart by running in separate directories.
SLOT = int(os.environ.get('PYNET_SLOT', '0'))
SLOT_COUNT = 8
# A slot supports at most 100 nodes and 500 mesh links.
MAX_SLOT = SLOT_COUNT - 1
MAX_NODES = 100
MAX_LINKS = 500
MESH_PORT_BASE = 17000 + SLOT * 500
SSH_PORT_BASE = 22000 + SLOT * 200
SSH_KEY_FILE = 'id_ed25519.key'
SSH_PUBKEY_FILE = SSH_KEY_FILE + '.pub'
SSH_CONNECT_ATTEMPTS = 100
SSH_RETRY_INTERVAL = 1
FASTD_SECRET_LENGTH = 64
HOST_ID = 1

__all__ = [
    'SLOT',
    'ActionTimeout',
    'CommandError',
    'CommandTimeout',
    'ConfigurationError',
    'Lab',
    'Node',
    'TestTimeoutError',
    'TestlabError',
    'connect',
    'finish',
    'image',
    'retry',
    'start',
]


class TestlabError(Exception):
    """Base class for errors raised by the test lab."""


class CommandError(TestlabError):
    """A local or remote command exited with a non-zero status."""

    def __init__(self, cmd, status, output=''):
        self.cmd = cmd
        self.status = status
        self.output = output
        super().__init__(cmd, status, output)

    def __str__(self):
        message = f'command failed ({self.status}): {self.cmd}'
        if self.output:
            message += f'\n{self.output}'
        return message


class TestTimeoutError(TestlabError, TimeoutError):
    """An operation did not finish within its timeout."""


class ActionTimeout(TestTimeoutError):
    def __str__(self):
        return 'action timed out'


class CommandTimeout(TestTimeoutError):
    def __init__(self, cmd):
        self.cmd = cmd
        super().__init__(cmd)

    def __str__(self):
        return f'timed out waiting for: {self.cmd}'


class ConsoleTimeout(TestTimeoutError):
    def __init__(self, hostname, needle=None):
        self.hostname = hostname
        self.needle = needle
        super().__init__(hostname, needle)

    def __str__(self):
        if self.needle is None:
            return f'timed out waiting for console data on {self.hostname}'
        return f'timed out waiting for {self.needle!r} on {self.hostname}'


class SlotError(TestlabError, ValueError):
    """A slot setting or capacity limit was violated."""


class InvalidSlotError(SlotError):
    def __init__(self, slot):
        self.slot = slot
        super().__init__(slot)

    def __str__(self):
        return f'PYNET_SLOT must be 0..{MAX_SLOT}, got {self.slot}'


class NodeLimitError(SlotError):
    def __str__(self):
        return f'at most {MAX_NODES} nodes per slot'


class LinkLimitError(SlotError):
    def __str__(self):
        return f'at most {MAX_LINKS} mesh links per slot'


class FastdSecretError(TestlabError, ValueError):
    def __str__(self):
        return (f'fastd secret must be {FASTD_SECRET_LENGTH} '
                'lowercase hex characters')


class ProgramNotFoundError(TestlabError):
    def __init__(self, program):
        self.program = program
        super().__init__(program)

    def __str__(self):
        return f'required program not found: {self.program}'


class ConnectionTypeError(TestlabError, ValueError):
    def __init__(self, conn_type):
        self.conn_type = conn_type
        super().__init__(conn_type)

    def __str__(self):
        return f'conn_type invalid: {self.conn_type}'


class ConfigurationError(TestlabError):
    def __init__(self, cause):
        self.cause = cause
        super().__init__(cause)

    def __str__(self):
        return f'another node failed to configure: {self.cause}'


if not 0 <= SLOT < SLOT_COUNT:
    raise InvalidSlotError(SLOT)


# Special thanks to:
#
# https://github.com/NixOS/nixpkgs/blob/2577ec293255cbb995e42a86169cc40c427a6e7d/nixos/lib/test-driver/test-driver.py#L129-L140
#
def retry(fn, timeout=180) -> None:
    """Call the given function repeatedly, with 1 second intervals,
    until it returns True or timeout seconds have passed (wall-clock:
    each attempt is an ssh round trip).
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if fn(False):
            return
        time.sleep(1)

    if not fn(True):
        raise ActionTimeout()


def find_program(name):
    """Resolve a program in PATH or raise :class:`ProgramNotFoundError`."""
    path = shutil.which(name)
    if path is None:
        raise ProgramNotFoundError(name)
    return path


def run(args):
    """Run a local command given as argv sequence, return its stdout and
    raise :class:`CommandError` on a non-zero exit status."""
    res = subprocess.run(  # noqa: S603
        args, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise CommandError(
            ' '.join(str(arg) for arg in args), res.returncode,
            res.stdout + res.stderr)
    return res.stdout


def debug_print(since, hostname):
    def printfn(message):
        delta = time.time() - since
        print(f'[{delta:>8.2f} | {hostname:<9}] {message}')
    return printfn


def build_mesh_ifaces(node, host_id, eth_driver):
    args = []
    mesh_id = 1
    for _, _, conn_type, port in node.mesh_links:
        if conn_type not in ('listen', 'connect'):
            raise ConnectionTypeError(conn_type)
        args += [
            '-device',
            (f'{eth_driver},addr=0x{10 + mesh_id:02x},'
             f'netdev=mynet{mesh_id},id=m_nic{mesh_id},'
             f'mac=52:54:{host_id:02x}:{node.id:02x}:34:{10 + mesh_id:02x}'),
            '-netdev',
            f'socket,id=mynet{mesh_id},{conn_type}=127.0.0.1:{port}',
        ]
        mesh_id += 1
    return args


def mesh_connect_ports(node):
    ports = []
    for _, _, conn_type, port in node.mesh_links:
        if conn_type not in ('listen', 'connect'):
            raise ConnectionTypeError(conn_type)
        if conn_type == 'connect':
            ports.append(port)
    return ports


def accelerator_args():
    accel = os.environ.get('GLUON_QEMU_ACCEL')
    if accel:
        return ['-accel', accel]
    if os.access('/dev/kvm', os.R_OK | os.W_OK):
        return ['-enable-kvm']
    return ['-accel', 'tcg,thread=multi']


def bios_args():
    bios = os.environ.get('GLUON_QEMU_BIOS')
    return ['-bios', bios] if bios else []


def client_netdev(node, ssh_port):
    if node.client_tap:
        return (f'tap,id=hn2,script=no,downscript=no,'
                f'ifname={node.if_client}')
    # in config mode, the device is used for configuration with net 192.168.1.0/24
    return ('user,id=hn2,hostfwd=tcp:127.0.0.1:'
            f'{ssh_port}-192.168.1.1:22,net=192.168.1.15/24')


def mac_to_ip6(mac, net):
    mac_bytes = [int(x, 16) for x in mac.split(':')]
    x = list(next(net.hosts()).packed)
    x[8:] = [mac_bytes[0] ^ 0x02, *mac_bytes[1:3], 0xFF, 0xFE,
             *mac_bytes[3:]]
    return ipaddress.ip_address(bytes(x))


def _log_chunk(master, log, chunk):
    with contextlib.suppress(BlockingIOError):
        os.write(master, chunk)
    log.write(chunk)
    log.flush()


async def ssh_call(p, cmd):
    res = await p.run(cmd)
    if res.exit_status != 0:
        raise CommandError(cmd, res.exit_status, res.stdout + res.stderr)
    return res.stdout


async def set_mesh_devs(p, devs):
    # Assign the 'mesh' role; gluon-reconfigure generates the network
    # and firewall configuration from it.
    for d in devs:
        await ssh_call(p, f'uci set gluon.iface_{d}=interface')
        await ssh_call(p, f'uci set gluon.iface_{d}.name={shlex.quote(d)}')
        await ssh_call(
            p, f"uci add_list gluon.iface_{d}.role={shlex.quote('mesh')}")

    await ssh_call(p, 'uci commit gluon')


async def wait_bash_cmd(cmd, timeout=60):  # noqa: ASYNC109
    proc = await asyncio.create_subprocess_exec(
        find_program('bash'), '-c', cmd)
    try:
        status = await asyncio.wait_for(proc.wait(), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise CommandTimeout(cmd) from None
    if status != 0:
        raise CommandError(cmd, status)


async def configure_client_if(node):
    ifname = node.if_client
    node.dbg(f'waiting for iface {ifname} to appear')

    ip = find_program('ip')
    await wait_bash_cmd(
        f'while ! {shlex.quote(ip)} link show dev {shlex.quote(ifname)}'
        ' &>/dev/null; do sleep 1; done;')

    host_id = HOST_ID
    # set mac of client tap iface on host system
    client_iface_mac = f'aa:54:{host_id:02x}:{node.id:02x}:34:02'
    run([ip, 'link', 'set', ifname, 'address', client_iface_mac])
    run([ip, 'link', 'set', ifname, 'up'])
    node.dbg(f'iface {ifname} appeared')


class Lab:
    """Runtime state and lifecycle of one test-lab run."""

    def __init__(self, workdir='.'):
        self.workdir = Path(workdir)
        self.args = None
        self.loop = None
        self.stdout_buffers = {}
        self.processes = {}
        self.masters = {}
        self.slaves = {}
        self.process_ready = {}
        self.bathost_entries = ''
        self.configured = False
        self.config_error = None
        self.config_done = None
        self.config_tasks = []
        self.qemu_tasks = []
        self.reader_tasks = []
        self.nodes = []
        self.qemu = None
        self.max_id = 0
        self.max_port = MESH_PORT_BASE
        self.initial_time = time.time()
        self.protocol = None

    def parse_args(self):
        parser = argparse.ArgumentParser()
        parser.add_argument("--run-forever", help="", action="store_true")
        parser.add_argument(
            "--run-tests-on-existing-instance", help="", action="store_true")
        parser.add_argument("--use-tmp-workdir", help="", action="store_true")
        return parser.parse_args()

    def prepare_workdir(self):
        if self.args.use_tmp_workdir:
            self.workdir = (Path(tempfile.gettempdir())
                            / f'gluon-qemu-testlab-{SLOT}')
        for sub in ('ssh', 'images', 'ptys', 'logs'):
            (self.workdir / sub).mkdir(parents=True, exist_ok=True)
        self.ensure_ssh_key()

    def ensure_ssh_key(self):
        sshdir = self.workdir / 'ssh'
        key_path = sshdir / SSH_KEY_FILE
        pub_path = sshdir / SSH_PUBKEY_FILE
        ssh_keygen = find_program('ssh-keygen')
        if key_path.exists():
            if not pub_path.exists():
                pub_path.write_text(run(
                    [ssh_keygen, '-y', '-f', str(key_path)]))
            return
        pub_path.unlink(missing_ok=True)
        run([ssh_keygen, '-t', 'ed25519', '-f', str(key_path), '-N', ''])

    def mark_existing_configured(self):
        # We expect the nodes to be already configured.
        for node in self.nodes:
            node.configured = True

    def launch_nodes(self):
        self.bathost_entries = ''.join(
            f'52:54:{HOST_ID:02x}:{node.id:02x}:34:02 {node.hostname}\n'
            for node in self.nodes)
        self.config_error = None
        self.config_done = asyncio.Event()
        self.config_tasks = []
        self.qemu_tasks = []
        self.reader_tasks = []
        for node in self.nodes:
            self.process_ready[node.id] = asyncio.Event()
            self.qemu_tasks.append(
                self.loop.create_task(self.gen_qemu_call(image, node)))
            self.reader_tasks.append(
                self.loop.create_task(self.read_to_buffer(node)))
            self.config_tasks.append(
                self.loop.create_task(self.configure_node(node)))
        self.configured = True

    async def _wait_for_configuration(self):
        config_tasks = set(self.config_tasks)
        watched = set(self.config_tasks) | set(self.qemu_tasks) \
            | set(self.reader_tasks)
        while config_tasks:
            done, watched = await asyncio.wait(
                watched, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                config_tasks.discard(task)
                task.result()

    def wait_for_configuration(self):
        try:
            self.loop.run_until_complete(self._wait_for_configuration())
        except BaseException:
            tasks = [*self.config_tasks, *self.qemu_tasks, *self.reader_tasks]
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                self.loop.run_until_complete(
                    asyncio.gather(*tasks, return_exceptions=True))
            raise

    def start(self):
        """Boot and configure every node declared so far: interface roles,
        uci settings, SSH key, gluon-reconfigure. Returns once all are
        reachable."""
        if self.configured:
            return self.loop

        self.args = self.parse_args()
        if not self.args.run_tests_on_existing_instance:
            self.qemu = find_program('qemu-system-x86_64')
        self.prepare_workdir()
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)

        if self.args.run_tests_on_existing_instance:
            self.mark_existing_configured()
            return self.loop

        if not self.args.run_forever:
            # atexit rather than finish(): a failing scenario never reaches
            # finish(). Runs after the qemus are terminated (atexit unwinds
            # in reverse).
            atexit.register(self.discard_artifacts)

        self.launch_nodes()
        self.wait_for_configuration()
        return self.loop

    def finish(self):
        """Shut the nodes down. With ``--run-forever`` they stay up for
        inspection, along with the images, ssh key and console symlinks."""
        if self.args.run_tests_on_existing_instance:
            return

        if self.args.run_forever:
            try:
                print('Running forever. Well, at least till CTRL + C is pressed.')
                self.loop.run_forever()
            except KeyboardInterrupt:
                print('Exiting now. Closing qemus.')

    def discard_artifacts(self):
        """Remove generated image copies, SSH keys and console symlinks.
        The logs and tracked placeholders stay."""
        imagedir = self.workdir / 'images'
        if imagedir.is_dir():
            for path in imagedir.glob('*.img'):
                path.unlink(missing_ok=True)
        for name in (SSH_KEY_FILE, SSH_PUBKEY_FILE):
            (self.workdir / 'ssh' / name).unlink(missing_ok=True)
        ptydir = self.workdir / 'ptys'
        if ptydir.is_dir():
            for path in ptydir.glob('node*'):
                if path.is_symlink():
                    path.unlink(missing_ok=True)

    def prepare_qemu(self, image_file, node):
        imgfile = self.workdir / 'images' / f'{node.id:02x}.img'
        shutil.copyfile(image_file, imgfile)

        host_id = HOST_ID
        nat_mac = f'52:54:{host_id:02x}:{node.id:02x}:34:01'
        client_mac = f'52:54:{host_id:02x}:{node.id:02x}:34:02'
        eth_driver = 'rtl8139'
        ssh_port = SSH_PORT_BASE + node.id
        ssh_port_configured = SSH_PORT_BASE + 100 + node.id
        wan_netdev = ('user,id=hn1,hostfwd=tcp:127.0.0.1:'
                      f'{ssh_port_configured}-10.0.2.15:22')
        call = [
            '-nographic',
            '-m', '256',
            '-netdev', wan_netdev,
            '-device', (f'{eth_driver},addr=0x06,netdev=hn1,id=nic1,'
                        f'mac={nat_mac}'),
            '-netdev', client_netdev(node, ssh_port),
            '-device', (f'{eth_driver},addr=0x05,netdev=hn2,id=nic2,'
                        f'mac={client_mac}'),
            *accelerator_args(),
            *bios_args(),
        ]
        args = [
            self.qemu or find_program('qemu-system-x86_64'),
            '-drive', f'format=raw,file={imgfile}',
            *call,
            *build_mesh_ifaces(node, host_id, eth_driver),
        ]
        master, slave = os.openpty()
        pty_path = self.workdir / 'ptys' / f'node{node.id}'
        try:
            if pty_path.is_symlink():
                pty_path.unlink()
            pty_path.symlink_to(os.ttyname(slave))
        except BaseException:
            os.close(master)
            os.close(slave)
            raise
        return args, master, slave

    def close_pty(self, node_id):
        for fds in (self.masters, self.slaves):
            fd = fds.pop(node_id, None)
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def terminate_node(self, node_id, process):
        try:
            process.terminate()
        finally:
            self.close_pty(node_id)

    async def gen_qemu_call(self, image_file, node):
        for port in mesh_connect_ports(node):
            await wait_bash_cmd(
                f'while ! ss -tlp4n | grep ":{port}" &>/dev/null;'
                ' do sleep 1; done;')
        args, master, slave = self.prepare_qemu(image_file, node)
        self.masters[node.id] = master
        self.slaves[node.id] = slave
        try:
            process = await asyncio.create_subprocess_exec(
                *args, stdout=subprocess.PIPE, stdin=master)
        except BaseException:
            self.close_pty(node.id)
            raise
        atexit.register(self.terminate_node, node.id, process)
        self.processes[node.id] = process
        self.process_ready[node.id].set()

    async def read_to_buffer(self, node):
        await self.process_ready[node.id].wait()
        process = self.processes[node.id]
        master = self.masters[node.id]
        self.stdout_buffers[node.id] = b''

        log_path = self.workdir / 'logs' / f'{node.hostname}.log'
        log = await asyncio.to_thread(log_path.open, 'wb')
        try:
            while True:
                chunk = await process.stdout.read(1024)
                if not chunk:
                    break
                self.stdout_buffers[node.id] += chunk
                await asyncio.to_thread(_log_chunk, master, log, chunk)
        finally:
            await asyncio.to_thread(log.close)

    async def wait_for(self, node, b, timeout=180):  # noqa: ASYNC109
        i = node.id
        needle = b.encode('utf-8')
        deadline = time.monotonic() + timeout
        while self.stdout_buffers.get(i) is None:
            if time.monotonic() >= deadline:
                raise ConsoleTimeout(node.hostname)
            await asyncio.sleep(0.01)
        while needle not in self.stdout_buffers[i]:
            if time.monotonic() >= deadline:
                raise ConsoleTimeout(node.hostname, b)
            await asyncio.sleep(0.05)

    async def add_hosts(self, p):
        host_entries = ''.join(
            f'{a} {node.hostname}\n'
            for node in self.nodes for a in node.addresses)
        await ssh_call(
            p, 'cat >> /etc/hosts <<EOF\n' + host_entries + '\n')
        await ssh_call(
            p, 'cat >> /etc/bat-hosts <<EOF\n' + self.bathost_entries + '\n')

    async def add_ssh_key(self, p):
        keyfile = self.workdir / 'ssh' / SSH_PUBKEY_FILE
        content = await asyncio.to_thread(keyfile.read_text)
        await ssh_call(
            p, 'cat >> /etc/dropbear/authorized_keys <<EOF\n' + content)

    async def config_node(self, node, ssh_conn):
        p = ssh_conn
        mesh_ifaces = [ifname for ifname, *_ in node.mesh_links]

        await set_mesh_devs(p, mesh_ifaces)
        await ssh_call(p, f'pretty-hostname {node.hostname}')
        await self.add_ssh_key(p)

        # do uci configs
        for cmd in node.uci_sets:
            await ssh_call(p, cmd)
        for cmd in set(node.uci_commits):
            await ssh_call(p, cmd)

        # apply interface roles, domain and uci changes
        await ssh_call(p, 'gluon-reconfigure')

        prefix = (await ssh_call(
            p, 'gluon-show-site | jsonfilter -e @.prefix6')).strip()
        prefix = ipaddress.ip_network(prefix)

        mac = (await ssh_call(p, 'uci get network.client.macaddr')).strip()
        node.addresses.append(mac_to_ip6(mac, prefix))

        # reboot to operational mode
        await ssh_call(
            p, 'uci set gluon-setup-mode.@setup_mode[0].configured=\'1\'')
        await ssh_call(p, 'uci commit gluon-setup-mode')
        await ssh_call(p, 'reboot')

        await self.wait_for(node, 'reboot: Restarting system')
        node.dbg('leaving config mode (reboot)')
        # flush buffer
        self.stdout_buffers[node.id] = b''.join(
            self.stdout_buffers[node.id].split(
                b'reboot: Restarting system')[1:])
        await self.wait_for(node, 'Please press Enter to activate this console.')
        node.dbg('console appeared (again)')

    async def configure_node(self, node):
        try:
            await self._configure_node(node)
        except Exception as exc:
            if self.config_error is None:
                self.config_error = exc
            if self.config_done is not None:
                self.config_done.set()
            raise

    async def _configure_node(self, node):
        if node.client_tap:
            await configure_client_if(node)

        node.dbg('configuring node')
        async with Node.SSHConnection(node) as conn:
            node.dbg('connection established')
            await self.config_node(node, conn)

        node.dbg(node.hostname + ' configured')
        node.configured = True

        # wait till all nodes are configured
        if all(n.configured for n in self.nodes):
            self.config_done.set()
        await self.config_done.wait()
        if self.config_error is not None:
            raise ConfigurationError(self.config_error)

        # add /etc/hosts entries
        async with Node.SSHConnection(node) as conn:
            await self.add_hosts(conn)
            node.dbg('/etc/hosts is now adjusted')


class Node:
    """A Gluon node, booted as a QEMU guest by :func:`start`.

    Calls before :func:`start` (mesh links, uci settings, domain) are
    recorded and applied while the guest is configured; calls after run
    on the booted node over SSH. ``dbg`` prints a timestamped line to
    stdout; the node console is written to the log file by QEMU.
    """

    def __init__(self, lab=None):
        self.lab = default_lab if lab is None else lab
        if self.lab.max_id >= MAX_NODES:
            raise NodeLimitError()
        self.lab.max_id += 1
        self.lab.nodes.append(self)
        self.id = self.lab.max_id
        self.hostname = f'node{self.id}'
        self.mesh_links = []
        self.if_index_max = 1
        self.uci_sets = []
        self.uci_commits = []
        self.configured = False
        self.addresses = []
        self.client_tap = False  # host tap on client interface (requires root)
        self.dbg = debug_print(self.lab.initial_time, self.hostname)

    def add_mesh_link(self, peer, _is_peer=False, _port=None):
        """Give this node and peer an interface on a shared segment.
        See :func:`connect`."""
        if _port is None:
            if self.lab.max_port >= MESH_PORT_BASE + MAX_LINKS:
                raise LinkLimitError()
            self.lab.max_port += 1
            port = self.lab.max_port
            conn_type = 'listen'
        else:
            port = _port
            conn_type = 'connect'
        self.if_index_max += 1
        ifname = f'eth{self.if_index_max}'
        self.mesh_links.append((ifname, peer, conn_type, port))
        if not _is_peer:
            peer.add_mesh_link(self, _is_peer=True, _port=port)
        return ifname

    def set_fastd_secret(self, secret):
        if (not isinstance(secret, str) or len(secret) != FASTD_SECRET_LENGTH
                or any(k not in '1234567890abcdef' for k in secret)):
            raise FastdSecretError()
        self.uci_set('fastd', 'mesh_vpn', 'secret', secret)
        self.uci_set('fastd', 'mesh_vpn', 'enabled', 1)

    def uci_set(self, config, section, option, value):
        """Set a uci option, applied before gluon-reconfigure runs."""
        self.uci_sets.append(
            f'uci set {config}.{section}.{option}='
            f'{shlex.quote(str(value))}')
        self.uci_commits.append(f'uci commit {config}')

    def set_domain(self, domain_code):
        """Put the node in a site domain, for multidomain sites."""
        self.uci_set('gluon', 'core', 'domain', domain_code)

    @property
    def if_client(self):
        # Host-visible when the node has a client tap, so it carries the
        # slot; parallel runs would otherwise create the same interface.
        return f'client{SLOT}_{self.id}'

    def execute_in_background(self, cmd, _msg=True):
        """Start a command on the node without waiting. The handle's
        ``cancel()`` interrupts it and waits for it to end."""
        return BackgroundCommand(self, cmd, _msg)

    def execute(self, cmd):
        """Run a shell command on the node and return
        ``(exit_status, output)``, with stderr folded into output."""
        t = self.execute_in_background(cmd, _msg=False).task
        self.lab.loop.run_until_complete(t)

        res = t.result()
        return (res.exit_status, res.stdout.strip())

    def succeed(self, cmd):
        """Run a command that has to work and return its output.
        A non-zero exit logs the output and raises."""
        status, stdout = self.execute(cmd)

        if status != 0:
            msg = (f'Expected success: command "{cmd}" failed with '
                   f'exit status {status}.')
            self.dbg(msg)
            self.dbg('Stdout/stderr was:')
            for line in stdout.split('\n'):
                self.dbg('| ' + line)
            raise CommandError(cmd, status, stdout)
        self.dbg(
            f'Expected success: command "{cmd}" succeeded with '
            f'exit status {status}.')
        return stdout

    def wait_until_succeeds(self, cmd, timeout=180):
        """Run a command once a second until it exits zero (wall-clock
        timeout) and return its output."""
        output = ""

        def check_success(is_last_attempt) -> bool:
            nonlocal output
            if is_last_attempt:
                output = self.succeed(cmd)
                return True
            status, output = self.execute(cmd)
            return status == 0

        self.dbg(f'Waiting until "{cmd}" succeeds.')
        retry(check_success, timeout)
        self.dbg(f'"{cmd}" succeeded.')
        return output

    class SSHConnection:

        def __init__(self, node):
            self.node = node

        async def __aenter__(self):
            # client_tap nodes are reached over the client interface only
            # in config mode; afterwards the tap may live in a client
            # netns, so the WAN hostfwd port is used.
            if self.node.client_tap and not self.node.configured:
                # client iface link local addr
                ifname = self.node.if_client
                host_id = HOST_ID
                lladdr = (f'fe80::5054:{host_id:02x}ff:fe{self.node.id:02x}'
                          ':3402')
                addr = lladdr + '%' + ifname
                port = 22
            else:
                addr = '127.0.0.1'
                port = SSH_PORT_BASE + self.node.id
                if self.node.configured:
                    port += 100

            keyfile = self.node.lab.workdir / 'ssh' / SSH_KEY_FILE

            async def connect():
                return await asyncssh.connect(
                    addr, username='root', port=port, known_hosts=None,
                    client_keys=[str(keyfile)])

            # 100 retries
            for _ in range(SSH_CONNECT_ATTEMPTS):
                try:
                    self.conn = await connect()
                except (asyncssh.misc.ConnectionLost, ConnectionResetError,
                        OSError):
                    await asyncio.sleep(SSH_RETRY_INTERVAL)
                else:
                    return self.conn

            self.conn = await connect()
            return self.conn

        async def __aexit__(self, type, value, traceback):
            self.conn.close()

    ssh_conn = SSHConnection


class BackgroundCommand:
    """Handle for a command running in the background on a node."""

    def __init__(self, node, cmd, msg=True):
        self.cmd = cmd
        self.node = node
        self.process = None
        self._started = asyncio.Event()
        self.task = node.lab.loop.create_task(self._run())
        if msg:
            node.dbg(f'Command "{cmd}" started in background.')

    async def _run(self):
        try:
            async with Node.SSHConnection(self.node) as conn:
                res = await conn.create_process(
                    self.cmd, stderr=asyncssh.STDOUT)
                self.process = res
                self._started.set()
                return await res.wait()
        finally:
            self._started.set()

    def cancel(self):
        loop = self.node.lab.loop
        if not self.task.done() and self.process is None:
            loop.run_until_complete(self._started.wait())
        if self.process is not None and not self.task.done():
            with contextlib.suppress(OSError, asyncssh.Error):
                self.process.send_signal('INT')
        if not self.task.done():
            loop.run_until_complete(self.task)
        else:
            self.task.result()
        self.node.dbg(f'Sent SIGINT to command "{self.cmd}".')


default_lab = Lab()


def start():
    """Boot and configure every node declared so far: interface roles,
    uci settings, SSH key, gluon-reconfigure. Returns once all are
    reachable."""
    return default_lab.start()


def finish():
    """Shut the nodes down. With ``--run-forever`` they stay up for
    inspection, along with the images, ssh key and console symlinks."""
    default_lab.finish()


def discard_artifacts():
    """Remove generated image copies, SSH keys and console symlinks.
    The logs and tracked placeholders stay."""
    default_lab.discard_artifacts()


def connect(a, b):
    """Put a mesh link between two nodes: a segment only they share."""
    a.add_mesh_link(b)
