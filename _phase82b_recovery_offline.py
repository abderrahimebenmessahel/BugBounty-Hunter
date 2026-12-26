"""Run recovery checks with socket egress and DNS refused in this process."""
import asyncio
import ssl
import socket
import sys
import runpy
import tempfile
from unittest import mock
import requests

ATTEMPTS = []
EVENTS = {'socket.connect', 'socket.getaddrinfo', 'socket.gethostbyname',
          'socket.gethostbyaddr', 'socket.getnameinfo', 'socket.sendto', 'socket.sendmsg'}

def audit(event, args):
    if event in EVENTS:
        ATTEMPTS.append(event)
        raise RuntimeError('Offline recovery refuses ' + event)

sys.addaudithook(audit)

def deny(name):
    def blocked(*args, **kwargs):
        ATTEMPTS.append(name)
        raise RuntimeError('Offline recovery refuses ' + name)
    return blocked

for name in ('getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr',
             'getnameinfo', 'create_connection'):
    setattr(socket, name, deny(name))
for name in ('connect', 'connect_ex', 'sendto', 'sendmsg'):
    if hasattr(socket.socket, name):
        setattr(socket.socket, name, deny('socket.' + name))

mode, *args = sys.argv[1:]
try:
    if mode == 'adversarial':
        try:
            runpy.run_path('_phase82b_adversarial.py', run_name='__main__')
            rc = 0
        except SystemExit as exc:
            rc = exc.code or 0
    elif mode == 'pytest':
        import pytest
        rc = pytest.main(args + ['-q', '-p', 'no:randomly', '-p', 'no:cacheprovider',
                                '--basetemp', tempfile.mkdtemp(prefix='p82b_recovery_')])
    else:
        raise ValueError('expected pytest or adversarial')
finally:
    print('RECOVERY_NETWORK_ATTEMPTS:', len(ATTEMPTS), ATTEMPTS)
sys.exit(rc if rc else int(bool(ATTEMPTS)))
