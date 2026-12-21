import os
import time
import atexit
import shutil
import shlex
import asyncio
import argparse
import asyncssh
import ipaddress
import subprocess
from operator import itemgetter


image = os.environ.get('GLUON_IMAGE', 'image.img')

# Each parallel run picks a slot that shifts every host port it binds;
# per-run files are kept apart by running in separate directories.
SLOT = int(os.environ.get('PYNET_SLOT', '0'))
if not 0 <= SLOT <= 7:
    raise ValueError('PYNET_SLOT must be 0..7')
# A slot supports at most 99 nodes and 499 mesh links.
MESH_PORT_BASE = 17000 + SLOT * 500
SSH_PORT_BASE = 22000 + SLOT * 200
SSH_KEY_FILE = 'id_ed25519.key'
SSH_PUBKEY_FILE = SSH_KEY_FILE + '.pub'
HOST_ID = 1

__all__ = [
    'Node', 'connect', 'start', 'finish', 'SLOT', 'retry', 'image',
]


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
        raise Exception("action timed out")

class Node:
    """A Gluon node, booted as a QEMU guest by :func:`start`.

    Calls before :func:`start` (mesh links, uci settings, domain) are
    recorded and applied while the guest is configured; calls after run
    on the booted node over SSH. ``dbg`` prints a timestamped line to
    stdout; the node console is written to the log file by QEMU.
    """

    max_id = 0
    max_port = MESH_PORT_BASE
    all_nodes = []

    def __init__(self):
        if Node.max_id >= 99:
            raise ValueError('at most 99 nodes per slot')
        Node.max_id += 1
        Node.all_nodes += [self]
        self.id = Node.max_id
        self.hostname = 'node' + str(self.id)
        self.mesh_links = []
        self.if_index_max = 1
        self.uci_sets = []
        self.uci_commits = []
        self.configured = False
        self.addresses = []
        self.client_tap = False  # host tap on the client interface (requires root)
        self.dbg = debug_print(initial_time, self.hostname)

    def add_mesh_link(self, peer, _is_peer=False, _port=None):
        """Give this node and peer an interface on a shared segment.
        See :func:`connect`."""
        self.if_index_max += 1
        ifname = 'eth' + str(self.if_index_max)
        if _port is None:
            if Node.max_port >= MESH_PORT_BASE + 499:
                raise ValueError('at most 499 mesh links per slot')
            Node.max_port += 1
            port = Node.max_port
            conn_type = 'listen'
        else:
            port = _port
            conn_type = 'connect'
        self.mesh_links.append((ifname, peer, conn_type, port))
        if not _is_peer:
            peer.add_mesh_link(self, _is_peer=True, _port=port)
        return ifname

    def set_fastd_secret(self, secret):
        if (not isinstance(secret, str) or len(secret) != 64
                or any(k not in "1234567890abcdef" for k in secret)):
            raise ValueError('fastd secret must be 64 lowercase hex characters')
        self.uci_set('fastd', 'mesh_vpn', 'secret', secret)
        self.uci_set('fastd', 'mesh_vpn', 'enabled', 1)

    def uci_set(self, config, section, option, value):
        """Set a uci option, applied before gluon-reconfigure runs."""
        self.uci_sets += [f"uci set {config}.{section}.{option}={shlex.quote(str(value))}"]
        self.uci_commits += [f"uci commit {config}"]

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
        class bg_cmd:
            def __init__(self, node, cmd):
                self.cmd = cmd
                self.node = node
                self.process = None

                async def _async_execute():
                    async with Node.ssh_conn(self.node) as conn:
                        res = await conn.create_process(cmd, stderr=asyncssh.STDOUT)
                        self.process = res
                        return await res.wait()

                self.task = loop.create_task(_async_execute())

                if _msg:
                    node.dbg(f'Command "{cmd}" started in background.')

            def cancel(self):
                async def wait_started():
                    while self.process is None and not self.task.done():
                        await asyncio.sleep(0.01)

                if self.process is None and not self.task.done():
                    loop.run_until_complete(wait_started())
                if self.process is not None and not self.task.done():
                    try:
                        self.process.send_signal('INT')
                    except Exception:
                        pass
                if not self.task.done():
                    loop.run_until_complete(self.task)
                else:
                    self.task.result()
                self.node.dbg(f'Sent SIGINT to command "{self.cmd}".')

        return bg_cmd(self, cmd)

    def execute(self, cmd):
        """Run a shell command on the node and return
        ``(exit_status, output)``, with stderr folded into output."""
        t = self.execute_in_background(cmd, _msg=False).task
        loop.run_until_complete(t)

        res = t.result()
        return (res.exit_status, res.stdout.strip())

    def succeed(self, cmd):
        """Run a command that has to work and return its output.
        A non-zero exit logs the output and raises."""
        status, stdout = self.execute(cmd)

        if status != 0:
            msg = f'Expected success: command "{cmd}" failed with exit status {status}.'
            self.dbg(msg)
            self.dbg('Stdout/stderr was:')
            for line in stdout.split('\n'):
                self.dbg('| ' + line)
            raise Exception(msg)
        else:
            self.dbg(f'Expected success: command "{cmd}" succeeded with exit status {status}.')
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
            else:
                status, output = self.execute(cmd)
                return status == 0

        self.dbg(f'Waiting until "{cmd}" succeeds.')
        retry(check_success, timeout)
        self.dbg(f'"{cmd}" succeeded.')
        return output

    class ssh_conn:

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

            keyfile = os.path.join(workdir, 'ssh', SSH_KEY_FILE)
            conn = lambda: asyncssh.connect(addr, username='root', port=port, known_hosts=None, client_keys=[keyfile])

            # 100 retries
            for i in range(100):
                try:
                    self.conn = await conn()
                    return self.conn
                except asyncssh.misc.ConnectionLost:
                    await asyncio.sleep(1)
                except ConnectionResetError:
                    await asyncio.sleep(1)
                except OSError:
                    await asyncio.sleep(1)

            self.conn = await conn()
            return self.conn

        async def __aexit__(self, type, value, traceback):
            self.conn.close()


def run(cmd):
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if res.returncode != 0:
        raise Exception(f'command failed: {cmd}\n{res.stdout}{res.stderr}')

stdout_buffers = {}
processes = {}
masters = {}
workdir = "./"

async def gen_qemu_call(image, node):

    imgdir = os.path.join(workdir, 'images')
    if not os.path.exists(imgdir):
        os.mkdir(imgdir)

    imgfile = os.path.join(imgdir, f'{node.id:02x}.img')
    shutil.copyfile(image, imgfile)

    # TODO: machine identifier
    host_id = HOST_ID
    nat_mac = f'52:54:{host_id:02x}:{node.id:02x}:34:01'
    client_mac = f'52:54:{host_id:02x}:{node.id:02x}:34:02'

    mesh_ifaces = []
    mesh_id = 1

    eth_driver = 'rtl8139'
    # eth_driver = 'e1000'
    # eth_driver = 'pcnet' # driver is buggy
    # eth_driver = 'vmxnet3' # no driver in gluon
    # eth_driver = 'ne2k_pci' # driver seems buggy
    # eth_driver = 'virtio-net-pci'

    for _, _, conn_type, port in node.mesh_links:
        if conn_type not in ['listen', 'connect']:
            raise ValueError(f'conn_type invalid: {conn_type}')

        if conn_type == 'connect':
            await wait_bash_cmd(
                f'while ! ss -tlp4n | grep ":{port}" &>/dev/null;'
                ' do sleep 1; done;')

        mesh_ifaces += [
            '-device', (f'{eth_driver},addr=0x{10 + mesh_id:02x},'
                f'netdev=mynet{mesh_id},id=m_nic{mesh_id},'
                f'mac=52:54:{host_id:02x}:{node.id:02x}:{10 + mesh_id:02x}'),
            '-netdev',
            f'socket,id=mynet{mesh_id},{conn_type}=127.0.0.1:{port}'
        ]

        mesh_id += 1

    ssh_port = SSH_PORT_BASE + node.id
    ssh_port_configured = SSH_PORT_BASE + 100 + node.id

    wan_netdev = ('user,id=hn1,hostfwd=tcp:127.0.0.1:'
        f'{ssh_port_configured}-10.0.2.15:22')

    if node.client_tap:
        client_netdev = (f'tap,id=hn2,script=no,downscript=no,'
            f'ifname={node.if_client}')
    else:
        # in config mode, the device is used for configuration with net 192.168.1.0/24
        client_netdev = ('user,id=hn2,hostfwd=tcp:127.0.0.1:'
            f'{ssh_port}-192.168.1.1:22,net=192.168.1.15/24')

    call = ['-nographic',
            '-m', '256',
#            '-no-hpet',
#            '-cpu', 'host',
            '-netdev', wan_netdev,
            '-device', eth_driver + ',addr=0x06,netdev=hn1,id=nic1,mac=' + nat_mac,
            '-netdev', client_netdev,
            '-device', eth_driver + ',addr=0x05,netdev=hn2,id=nic2,mac=' + client_mac]

    accel = os.environ.get('GLUON_QEMU_ACCEL')
    if accel:
        call += ['-accel', accel]
    elif os.access('/dev/kvm', os.R_OK | os.W_OK):
        call += ['-enable-kvm']
    else:
        call += ['-accel', 'tcg,thread=multi']

    # needed to boot combined-efi images, e.g. an OVMF firmware path
    bios = os.environ.get('GLUON_QEMU_BIOS')
    if bios:
        call += ['-bios', bios]

    # '-d', 'guest_errors', '-d', 'cpu_reset', '-gdb', 'tcp::' + str(3000 + node.id),
    args = ['qemu-system-x86_64',
            '-drive', 'format=raw,file=' + imgfile] + call + mesh_ifaces

    master, slave = os.openpty()
    ptydir = os.path.join(workdir, 'ptys')
    if not os.path.exists(ptydir):
        os.mkdir(ptydir)
    pty_path = os.path.join(ptydir, f'node{node.id}')
    if os.path.islink(pty_path):
        os.remove(pty_path)
    os.symlink(os.ttyname(slave), pty_path)
    process = asyncio.create_subprocess_exec(*args, stdout=subprocess.PIPE, stdin=master)
    masters[node.id] = master

    p = await process
    atexit.register(p.terminate)
    processes[node.id] = p

async def ssh_call(p, cmd):
    res = await p.run(cmd)
    if res.exit_status != 0:
        raise Exception(f'command failed: {cmd}\n{res.stdout}{res.stderr}')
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

async def add_ssh_key(p):
    keyfile = os.path.join(workdir, 'ssh', SSH_PUBKEY_FILE)
    with open(keyfile) as f:
        content = f.read()
        await ssh_call(p, 'cat >> /etc/dropbear/authorized_keys <<EOF\n' + content)

async def wait_bash_cmd(cmd, timeout=60):
    proc = await asyncio.create_subprocess_exec(shutil.which("bash"), '-c', cmd)
    try:
        status = await asyncio.wait_for(proc.wait(), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError('timed out waiting for: ' + cmd)
    if status != 0:
        raise Exception(f'shell command failed ({status}): {cmd}')

async def configure_client_if(node):
    dbg = debug_print(initial_time, node.hostname)
    ifname = node.if_client

    dbg(f'waiting for iface {ifname} to appear')

    await wait_bash_cmd(
        f'while ! ip link show dev {ifname} &>/dev/null;'
        ' do sleep 1; done;')

    host_id = HOST_ID
    # set mac of client tap iface on host system
    client_iface_mac = f'aa:54:{host_id:02x}:{node.id:02x}:34:02'
    run(f'ip link set {ifname} address {client_iface_mac}')
    run(f'ip link set {ifname} up')
    dbg(f'iface {ifname} appeared')

async def configure_node(initial_time, node):
    global config_error
    try:
        await _configure_node(initial_time, node)
    except Exception as exc:
        if config_error is None:
            config_error = exc
        raise

async def _configure_node(initial_time, node):
    dbg = debug_print(initial_time, node.hostname)

    if node.client_tap:
        await configure_client_if(node)

    dbg('configuring node')

    async with Node.ssh_conn(node) as conn:
        dbg('connection established')
        await config_node(initial_time, node, conn)

    dbg(node.hostname + ' configured')
    node.configured = True

    # wait till all nodes are configured
    while not all(n.configured for n in Node.all_nodes):
        if config_error is not None:
            raise Exception(f'another node failed to configure: {config_error}')
        await asyncio.sleep(1)

    # add /etc/hosts entries
    async with Node.ssh_conn(node) as conn:
        await add_hosts(conn)
        dbg('/etc/hosts is now adjusted')

async def read_to_buffer(node):
    while processes.get(node.id) is None:
        await asyncio.sleep(0.01)
    process = processes[node.id]
    master = masters[node.id]
    stdout_buffers[node.id] = b""

    logdir = os.path.join(workdir, 'logs')
    if not os.path.exists(logdir):
        os.mkdir(logdir)

    with open(os.path.join(logdir, node.hostname + '.log'), 'wb') as f1:
        while True:
            b = await process.stdout.read(1024)
            if not b:
                break
            stdout_buffers[node.id] += b
            try:
                os.write(master, b)
            except BlockingIOError:
                # ignore the blocking error, when slave side is not opened
                pass
            f1.write(b)
            f1.flush()

async def wait_for(node, b, timeout=180):
    i = node.id
    needle = b.encode('utf-8')
    deadline = time.monotonic() + timeout
    while stdout_buffers.get(i) is None:
        if time.monotonic() >= deadline:
            raise TimeoutError('timed out waiting for console data on '
                + node.hostname)
        await asyncio.sleep(0.01)
    while needle not in stdout_buffers[i]:
        if time.monotonic() >= deadline:
            raise TimeoutError(f'timed out waiting for {b!r} on {node.hostname}')
        await asyncio.sleep(0.05)

async def add_hosts(p):
    host_entries = ""

    for n in Node.all_nodes:
        for a in n.addresses:
            host_entries += str(a) + " " + n.hostname + "\n"

    await ssh_call(p, 'cat >> /etc/hosts <<EOF\n' + host_entries + '\n')
    await ssh_call(p, 'cat >> /etc/bat-hosts <<EOF\n' + bathost_entries + '\n')

def debug_print(since, hostname):
    def printfn(message):
        delta = time.time() - since
        print(f'[{delta:>8.2f} | {hostname:<9}] {message}')
    return printfn

async def config_node(initial_time, node, ssh_conn):

    dbg = debug_print(initial_time, node.hostname)

    p = ssh_conn

    mesh_ifaces = list(map(itemgetter(0), node.mesh_links))

    await set_mesh_devs(p, mesh_ifaces)
    await ssh_call(p, 'pretty-hostname ' + node.hostname)
    await add_ssh_key(p)

    # do uci configs
    for cmd in node.uci_sets:
        await ssh_call(p, cmd)
    for cmd in set(node.uci_commits):
        await ssh_call(p, cmd)

    # apply interface roles, domain and uci changes
    await ssh_call(p, "gluon-reconfigure")

    prefix = (await ssh_call(p, 'gluon-show-site | jsonfilter -e @.prefix6')).strip()
    prefix = ipaddress.ip_network(prefix)

    mac = (await ssh_call(p, 'uci get network.client.macaddr')).strip()
    node.addresses.append(mac_to_ip6(mac, prefix))

    # reboot to operational mode
    await ssh_call(p, 'uci set gluon-setup-mode.@setup_mode[0].configured=\'1\'')
    await ssh_call(p, 'uci commit gluon-setup-mode')
    await ssh_call(p, 'reboot')

    await wait_for(node, 'reboot: Restarting system')
    dbg('leaving config mode (reboot)')
    # flush buffer
    stdout_buffers[node.id] = b''.join(stdout_buffers[node.id].split(b'reboot: Restarting system')[1:])
    await wait_for(node, 'Please press Enter to activate this console.')
    dbg('console appeared (again)')

bathost_entries = ""
configured = False
config_error = None
loop = None
config_tasks = []
args = None

def mac_to_ip6(mac, net):
    mac = list(map(lambda x: int(x, 16), mac.split(':')))
    x = list(next(net.hosts()).packed)
    x[8:] = [mac[0] ^ 0x02] + mac[1:3] + [0xff, 0xfe] + mac[3:]
    return ipaddress.ip_address(bytes(x))

def start():
    """Boot and configure every node declared so far: interface roles,
    uci settings, SSH key, gluon-reconfigure. Returns once all are
    reachable."""
    global workdir
    global configured
    if configured:
        return

    global args
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-forever", help="", action="store_true")
    parser.add_argument("--run-tests-on-existing-instance", help="", action="store_true")
    parser.add_argument("--use-tmp-workdir", help="", action="store_true")
    args = parser.parse_args()

    if args.use_tmp_workdir:
        workdir = os.path.join('/tmp', f'gluon-qemu-testlab-{SLOT}')
        os.makedirs(workdir, exist_ok=True)

    sshdir = os.path.join(workdir, 'ssh')
    if not os.path.exists(sshdir):
        os.mkdir(sshdir)

    key_path = os.path.join(sshdir, SSH_KEY_FILE)
    pub_path = os.path.join(sshdir, SSH_PUBKEY_FILE)
    if not os.path.exists(key_path):
        if os.path.exists(pub_path):
            os.unlink(pub_path)
        run(f'ssh-keygen -t ed25519 -f {shlex.quote(key_path)} -N ""')
    elif not os.path.exists(pub_path):
        run(f'ssh-keygen -y -f {shlex.quote(key_path)} > {shlex.quote(pub_path)}')

    global loop
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    if args.run_tests_on_existing_instance:
        # We expect the nodes to be already configured.
        for node in Node.all_nodes:
            node.configured = True

        return loop

    if not args.run_forever:
        # atexit rather than finish(): a failing scenario never reaches
        # finish(). Runs after the qemus are terminated (atexit unwinds
        # in reverse).
        atexit.register(discard_artifacts)

    host_id = HOST_ID
    global bathost_entries
    global config_tasks

    global config_error
    config_error = None

    for node in Node.all_nodes:
        bathost_entries += f"52:54:{host_id:02x}:{node.id:02x}:34:02 {node.hostname}\n"

    for node in Node.all_nodes:
        loop.create_task(gen_qemu_call(image, node))
        loop.create_task(read_to_buffer(node))
        config_tasks += [loop.create_task(configure_node(initial_time, node))]

    configured = True

    try:
        for config_task in config_tasks:
            loop.run_until_complete(config_task)
    except BaseException:
        for task in config_tasks:
            if not task.done():
                task.cancel()
        raise

    return loop

def discard_artifacts():
    """Remove generated image copies, SSH keys and console symlinks.
    The logs and tracked placeholders stay."""
    imagedir = os.path.join(workdir, 'images')
    if os.path.isdir(imagedir):
        for name in os.listdir(imagedir):
            if name.endswith('.img'):
                os.unlink(os.path.join(imagedir, name))
    for name in (SSH_KEY_FILE, SSH_PUBKEY_FILE):
        try:
            os.unlink(os.path.join(workdir, 'ssh', name))
        except FileNotFoundError:
            pass
    ptydir = os.path.join(workdir, 'ptys')
    if os.path.isdir(ptydir):
        for name in os.listdir(ptydir):
            path = os.path.join(ptydir, name)
            if name.startswith('node') and os.path.islink(path):
                os.unlink(path)

def finish():
    """Shut the nodes down. With ``--run-forever`` they stay up for
    inspection, along with the images, ssh key and console symlinks."""
    if args.run_tests_on_existing_instance:
        return

    if args.run_forever:
        try:
            print('Running forever. Well, at least till CTRL + C is pressed.')
            loop.run_forever()
        except KeyboardInterrupt:
            print('Exiting now. Closing qemus.')

def connect(a, b):
    """Put a mesh link between two nodes: a segment only they share."""
    a.add_mesh_link(b)


initial_time = time.time()
