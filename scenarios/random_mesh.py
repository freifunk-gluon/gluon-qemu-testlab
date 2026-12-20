#!/usr/bin/env python3
import random

from gluon_qemu_testlab.pynet import Node, connect, finish, start

NODE_COUNT = 30

nodes = []

for _ in range(NODE_COUNT):
    n = Node()

    if len(nodes) > 0:
        connect(n, random.choice(nodes))  # noqa: S311

    nodes.append(n)

start()
finish()

