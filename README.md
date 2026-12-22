# gluon-qemu-testlab

`gluon-qemu-testlab` boots Gluon x86-64 firmware images as QEMU guests,
wires them into virtual mesh topologies and drives them over SSH. It provides
the runtime and mesh DSL for Gluon's integration tests; the test scenarios
live next to the Gluon packages they exercise.

![picture of random mesh](mesh.gif)

## Requirements

- Linux, Python 3.11 or newer
- QEMU (`qemu-system-x86_64`), `ssh-keygen`, `ssh`, `bash` and iproute2 (`ip`, `ss`)
- KVM (`/dev/kvm` accessible) for fast guests; otherwise QEMU falls back to TCG
- Root and `ip` for attached clients (`mesh.attach_client`, `mesh.Client`)
- `tcpdump` and `scapy` (`pip install '.[firewall]'`) for firewall checks
- `curl` and `gzip` for `update_image.sh`

## Installation

```sh
pip install .
# with the helpers that craft packets through scapy:
pip install '.[firewall]'
```

For development, `pip install -e .` installs the `gluon_qemu_testlab`
package with its `pynet` and `mesh` modules from this checkout.

## Quickstart

Build a Gluon x86-64 image, download one with `./update_image.sh <url>`, or
use an existing image, then point `GLUON_IMAGE` at it:

```sh
export GLUON_IMAGE=../gluon/output/images/factory/gluon-*-x86-64.img
python3 scenarios/chain_4_nodes.py
```

Scenarios that attach clients (`mesh.attach_client`, `mesh.Client`) need
root for taps and network namespaces; run the virtualenv interpreter
explicitly in that case, for example
`sudo --preserve-env=GLUON_IMAGE,PYNET_SLOT /path/to/virtualenv/bin/python
scenario.py`.

Nodes boot into Gluon's config mode, are configured through SSH, reboot into
operational mode and become reachable as `node1`, `node2`, and so on. Node
consoles are written to `logs/nodeN.log` below the current working directory
and kept. Generated image copies, SSH keys and pty symlinks are removed on a
normal exit; use `--run-forever` to keep the guests and those files running
for inspection, and `--run-tests-on-existing-instance` to attach another
scenario to them.

## Example scenario

```python
from gluon_qemu_testlab.pynet import Node, connect, start, finish

a = Node()
b = Node()
c = Node()

connect(a, b)
connect(b, c)

start()
# tests go here
finish()
```

`gluon_qemu_testlab.mesh` builds on that with topology helpers (`pair`,
`chain`, `full_mesh`), routing-protocol detection, neighbour/route/ping waits,
uplink checks, respondd queries, firewall helpers and namespaced clients.

### Node API

```python
stdout = node.succeed("cmd")                   # run cmd; raise on non-zero exit status
stdout = node.wait_until_succeeds("cmd")       # retry cmd until it succeeds or times out
status, stdout = node.execute("cmd")           # run cmd and return status and stdout
process = node.execute_in_background("cmd")    # start a command in the background
process.cancel()                               # interrupt it and wait for exit
```

### Environment variables

- `GLUON_IMAGE` — firmware image to boot (default: `./image.img`)
- `GLUON_QEMU_BIOS` — firmware for QEMU's `-bios` (for `combined-efi` images)
- `GLUON_QEMU_ACCEL` — QEMU accelerator selection (defaults to KVM when
  `/dev/kvm` is writable, otherwise `tcg,thread=multi`)
- `PYNET_SLOT` — 0..7, shifts every host port and per-run interface name so
  runs can happen side by side; each slot supports at most 100 nodes and 500
  links. Parallel runs need separate working directories, or pass
  `--use-tmp-workdir` to use `gluon-qemu-testlab-<slot>` in the system temp
  directory (normally `/tmp`).
- `GLUON_TEST_V4_TARGET`, `GLUON_TEST_V6_TARGET`, `GLUON_TEST_DNS_NAME` —
  targets used by the uplink helpers in `gluon_qemu_testlab.mesh`

## Running package tests

`gluon-qemu-testlab-run` (also `python -m gluon_qemu_testlab.runner`) runs
the tests Gluon packages ship. A test is a script in a package's `tests/`
directory holding a `.gluon_tests` marker; it runs when its package, plus
any `# requires: a|b c` packages, is installed on the image. The installed
set is probed from a booted node once and cached as `<image>.packages`.
Each test runs in its own process, `PYNET_SLOT` and `<run-dir>/<test>/`
directory, with its output in `test.log` and the node consoles in `logs/`.

```sh
sudo "$(command -v python)" -m gluon_qemu_testlab.runner \
    --search package --search packages --run-dir tests/run \
    --image output/images/factory/gluon-*-x86-64.img.gz -j 2 [test ...]
```

`--image` takes a `.img` or `.img.gz` (unpacked beside the archive),
`--all` skips the probe and runs every test, and naming tests runs only
those.

## SSH access

While a node is in config mode it is reachable on `127.0.0.1:22001`,
`127.0.0.1:22002`, and so on (shifted by 200 per `PYNET_SLOT`). After
configuration it is reachable on `127.0.0.1:22101`, `127.0.0.1:22102`, and
so on. The helpers in `ssh/` and `scripts/ssh.sh` wrap that access with
host-key checks disabled.

## Wi-Fi

QEMU links guests over Ethernet, so the mesh stack is exercised without
802.11 frames. Gluon's wireless configuration can still be tested inside a
single guest with `mac80211_hwsim`:

- include `kmod-mac80211-hwsim` (plus `iw` and `wpad` as needed) in the test
  image through `GLUON_SITE_PACKAGES`;
- boot the node, load `mac80211_hwsim radios=N`, run `gluon-reconfigure`;
- assert the generated `wireless` UCI sections, hostapd configuration and
  the resulting interfaces.

The simulated radios exist only inside that guest; multi-node 802.11 meshing
needs real radios.

## Features

- Nodes resolve each other by name; `batctl tr node2` works through
  `/etc/bat-hosts`.
- `Node.set_fastd_secret()` sets the fastd secret before configuration.
- Attached clients (`mesh.attach_client` / `mesh.Client`) use a host
  tap and a network namespace so a client can roam between nodes. Call
  `mesh.attach_client(node)` before `start()`; `Client.move_to()` requires
  the nodes to have been started.
