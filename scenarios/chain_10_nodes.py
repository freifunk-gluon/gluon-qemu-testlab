#!/usr/bin/env python3
from gluon_qemu_testlab.pynet import Node, connect, finish, start

a = Node()
for _ in range(9):
    b = Node()
    connect(a, b)
    a = b

start()
finish()
