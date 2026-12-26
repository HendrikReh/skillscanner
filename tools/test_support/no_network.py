"""Linux launcher for the offline tests. Failure to load the filter fails the test."""

import os
import resource
import socket
import sys

import seccomp

# The service needs local Unix sockets. Kill the whole process on any other
# socket family, even when a worker thread or a Git helper opens the socket.
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
policy = seccomp.SyscallFilter(defaction=seccomp.ALLOW)
policy.add_rule(seccomp.KILL_PROCESS, "socket", seccomp.Arg(0, seccomp.NE, socket.AF_UNIX))
policy.load()
os.execv(sys.argv[1], sys.argv[1:])
