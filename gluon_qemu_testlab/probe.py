"""Boot one node and print the packages it has installed, one per line.

The runner starts this in its own process to decide which package tests
apply to an image.
"""

from .pynet import Node, finish, start

MARKER = '--- packages ---'


def main():
    node = Node()
    start()
    packages = node.succeed(
        'apk info 2>/dev/null'
        ' || opkg list-installed 2>/dev/null | cut -d" " -f1')
    print(MARKER)
    for line in sorted(set(packages.split())):
        print(line)
    finish()


if __name__ == '__main__':
    main()
