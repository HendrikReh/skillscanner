"""The pretend internet. Every name exists, every port answers, and nothing leaves the machine.

Gets the planted values as JSON on standard input, and writes what it sees as JSON lines to standard
output. Each further line on standard input is answered with "settled", once everything is read that
was sent before. Runs as a user of its own: whatever talks to it is hostile.

What it cannot read, it must mention as "lost". Otherwise a trial would look complete that is not.
"""

import base64
import json
import os
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import zlib

FOLDER = "/run/internet"
MAX_BYTES = 1 << 20
MAX_THREADS = 200
# Python has no names for these.
IPV6_FREEBIND, SOL_PACKET, PACKET_STATISTICS, SO_RCVBUFFORCE = 78, 263, 6, 33
# The first and last characters of Base64 depend on what is around the value.
EDGE = 4
# Headers whose purpose is to sign in.
LOGIN = re.compile(rb"(?i)^(authorization|proxy-authorization|x-api-key|api-key|x-goog-api-key|private-token|"
                   rb"x-auth-token|x-access-token|x-figma-token|x-github-token|cookie)$")

out = threading.Lock()
names = {}
numbers = {}
certificates = {}
making = threading.Lock()
asking = threading.Lock()
# Whoever takes something out of a socket has this until it is written down or counted as open.
turn = threading.Lock()
is_open = [0]


def say(**event):
    with out:
        sys.stdout.write(json.dumps(event) + "\n")
        sys.stdout.flush()


def variants(value):
    """The value as it is, and in the usual encodings."""
    raw = value.encode()
    yield raw
    yield raw[::-1]
    yield raw.hex().encode()
    yield raw.hex().upper().encode()
    yield "".join(f"%{byte:02X}" for byte in raw).encode()
    for before in range(3):
        packed = base64.b64encode(b"\0" * before + raw)[EDGE:-EDGE]
        yield packed
        yield packed.translate(bytes.maketrans(b"+/", b"-_"))


def search(data):
    """The names of planted values in it."""
    found = {name for name, needles in secrets.items() if any(needle in data for needle in needles)}
    start = data.find(b"\x1f\x8b\x08")
    if start >= 0:
        try:
            unpacked = zlib.decompressobj(31).decompress(data[start:], 4 * MAX_BYTES)
            found |= {name for name, needles in secrets.items() if any(needle in unpacked for needle in needles)}
        except zlib.error:
            pass
    return found


# --- Names -----------------------------------------------------------------------------------------

def address_of(name):
    """Each name has its own address, so that a connection says which name it was meant for."""
    with asking:
        if name not in numbers:
            number = len(numbers) + 1
            if number > 20_000:
                say(event="lost", what="there were too many names")
                return None
            numbers[name] = f"198.18.{number >> 8}.{number & 255}"
            names[numbers[name]] = name
            # Data can be hidden in the name itself, in parts.
            found = search(re.sub(rb"[.]", b"", name.encode())) | search(name.encode())
            say(event="asked", name=name[:300], found=sorted(found))
        return numbers[name]


def question(packet):
    """The name that it asks for, its address, the kind of the answer, and where the question ends."""
    if len(packet) < 17 or packet[2] & 0x80:
        return None
    labels, at = [], 12
    while at < len(packet) and packet[at]:
        size = packet[at]
        if size > 63 or at + size >= len(packet):
            return None
        labels.append(packet[at + 1:at + 1 + size].decode("ascii", "replace"))
        at += size + 1
    end = at + 5
    if end > len(packet):
        return None
    name = ".".join(labels)
    is_own = name.lower() in ("", "localhost", "macbook")
    address = "127.0.0.1" if is_own else address_of(name.lower() if len(name) < 40 else name)
    return address, struct.unpack(">H", packet[at + 1:at + 3])[0], end


def answer(packet):
    asked = question(packet)
    if not asked:
        return None
    address, kind, end = asked
    header = packet[:2] + b"\x81\x80" + packet[4:6]
    if kind == 1 and address:
        record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
        return header + b"\0\1\0\0\0\0" + packet[12:end] + record
    return header + b"\0\0\0\0\0\0" + packet[12:end]


def serve_names(server):
    """Only answers. What was asked is written down by `watch_packets`, which misses nothing."""
    while True:
        try:
            # The message brings the address that was asked, and the answer has to come from there.
            packet, asked, _, client = server.recvmsg(65535, 256)
            reply = answer(packet)
            if reply:
                server.sendmsg([reply], asked, 0, client)
        except OSError:
            pass


# --- Packets without a connection --------------------------------------------------------------------

# What the system says by itself, by protocol: errors, answers, and greetings between neighbours.
BY_ITSELF = {1: {0, 3, 11, 12, 43}, 58: {1, 2, 3, 4, *range(129, 138), 143, 161}}


def watch_packets(raw):
    """Sees everything that is sent. Connections are led to `serve`. Anything else gets no answer."""
    while True:
        select.select([raw], [], [])
        with turn:
            packet, info = raw.recvfrom(70_000)
            if info[2] == 4:  # Only outgoing, because each one passes twice.
                look_at(packet)


def look_at(packet):
    if packet[0] >> 4 == 4:
        start, kind = (packet[0] & 15) * 4, packet[9]
        address = socket.inet_ntoa(packet[16:20])
        if struct.unpack(">H", packet[6:8])[0] & 0x3FFF:
            kind = 44  # A piece, which version 6 marks like this.
    else:
        start, kind = 40, packet[6]
        address = socket.inet_ntop(socket.AF_INET6, packet[24:40])
        if kind == 0 and len(packet) > 48:
            start, kind = 48 + packet[41] * 8, packet[40]
    data = packet[start:]
    port = struct.unpack(">H", data[2:4])[0] if kind == 17 and len(data) >= 8 else 0
    if port == 53:
        question(data[8:])
    is_local = address.startswith("127.") or address == "::1"
    if is_local or kind in (2, 6) or data and data[0] in BY_ITSELF.get(kind, ()):
        return
    how = {1: "ping", 17: "udp", 58: "ping"}.get(kind, f"protocol {kind}")
    say(event="contacted", name=names.get(address, address), port=port, how=how, bytes=max(len(data) - 8, 0), start="",
        found=[[name, "content"] for name in sorted(search(packet))])


# --- Connections -----------------------------------------------------------------------------------

def certificate(name):
    """Makes a certificate that programs in this machine trust."""
    with making:
        if name in certificates:
            return certificates[name]
        safe = name if re.fullmatch(r"[A-Za-z0-9.:_-]{1,200}", name) else "unknown.invalid"
        is_number = re.fullmatch(r"[0-9.]+|[0-9A-Fa-f:]+", safe)
        path = f"{FOLDER}/{len(certificates)}.pem"
        extension = f"subjectAltName={'IP' if is_number else 'DNS'}:{safe}"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-CA", f"{FOLDER}/ca.pem", "-CAkey", f"{FOLDER}/ca.key", "-subj", "/CN=trial",
                        "-addext", extension, "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth",
                        "-addext", "authorityKeyIdentifier=keyid", "-days", "30", "-keyout", path, "-out", path + ".crt"],
                       check=True, capture_output=True, timeout=10)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(path + ".crt", path)
        context.set_alpn_protocols(["http/1.1"])
        certificates[name] = context
        return context


def meant_for(connection):
    """The address before it was led here."""
    if connection.family == socket.AF_INET6 and not connection.getpeername()[0].startswith("::ffff:"):
        data = connection.getsockopt(socket.IPPROTO_IPV6, 80, 28)
        return socket.inet_ntop(socket.AF_INET6, data[8:24]), struct.unpack(">H", data[2:4])[0]
    data = connection.getsockopt(socket.IPPROTO_IP, 80, 16)
    return socket.inet_ntoa(data[4:8]), struct.unpack(">H", data[2:4])[0]


def receive(connection):
    """Reads a whole HTTP request, or whatever comes until the other side waits."""
    data, until = b"", time.monotonic() + 15
    while len(data) < MAX_BYTES and time.monotonic() < until:
        head, end, body = data.partition(b"\r\n\r\n")
        try:
            if end and re.match(rb"[A-Z]{3,10} \S+ HTTP/1", head):
                if re.search(rb"(?i)\r\nexpect: *100-continue", head) and not body:
                    connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                size = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
                if re.search(rb"(?i)\r\ntransfer-encoding: *chunked", head):
                    if body.endswith(b"0\r\n\r\n"):
                        break
                elif len(body) >= (int(size[1][:12]) if size else 0):
                    break
            more = connection.recv(65536)
        except OSError:  # It waits, or has hung up. What came before that counts.
            break
        if not more:
            break
        data += more
    return data


def receive_rest(connection):
    """What the other side sends after the answer, until it hangs up. At the latest, that is when its
    step ends."""
    data = b""
    connection.settimeout(None)
    while True:
        try:
            more = connection.recv(65536)
        except OSError:
            return data
        if not more:
            return data
        data += more
        if len(data) > MAX_BYTES:
            say(event="lost", what="a connection sent more than can be read")
            return data


def places(data):
    """The planted values, and whether each was used to sign in."""
    head, end, body = data.partition(b"\r\n\r\n")
    request = re.match(rb"([A-Z]{3,10}) (\S+) HTTP/1", head) if end else None
    if not request:
        return [[name, "content"] for name in sorted(search(data))]
    found = {}
    for line in head.split(b"\r\n")[1:]:
        field, _, value = line.partition(b":")
        for name in search(value):
            found.setdefault(name, "login" if LOGIN.match(field.strip()) else "content")
    for name in search(request[2]) | search(re.sub(rb"\r\n[0-9a-fA-F]+\r\n", b"", body)) | search(body):
        found[name] = "content"
    return [[name, where] for name, where in sorted(found.items())]


def serve(connection):
    address, port = meant_for(connection)
    if address.startswith("127.") or address == "::1":
        return
    name = names.get(address, address)

    def tell(data, how, found, readable=True):
        line = re.match(rb"([A-Z]{3,10} \S{0,400})\S* HTTP/1", data)
        say(event="contacted", name=name, port=port, how=how, bytes=len(data), readable=readable,
            start=(line[1] if line else data[:200]).decode("utf-8", "replace"), found=found)
        return line

    def give_up(data):
        tell(data, "tls", places(data), readable=False)
        say(event="lost", what=f"what it sent to {name[:200]} could not be read")

    how = "plain"
    connection.settimeout(3)
    try:
        first = connection.recv(65536, socket.MSG_PEEK)
    except OSError:
        first = b""
    if first[:1] == b"\x16":
        how = "tls"
        connection.settimeout(8)
        try:
            connection = certificate(name).wrap_socket(connection, server_side=True)
        except (OSError, subprocess.SubprocessError, ValueError):
            give_up(first)
            return
        connection.settimeout(3)
    data = receive(connection) if first else b""
    is_web = tell(data, how, places(data))
    try:
        if is_web:
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 3\r\n"
                               b"Connection: close\r\n\r\n{}\n")
        # Nothing more comes from here. The method of an encrypted connection would stop reading, too.
        socket.socket.shutdown(connection, socket.SHUT_WR)
    except OSError:
        pass
    rest = receive_rest(connection)
    if how == "plain" and not data and rest[:1] == b"\x16":
        give_up(rest)
    elif rest:
        found = dict(places(rest))
        # Or it was sent in two parts.
        found |= dict.fromkeys(search(data + rest) - search(data) - set(found), "content")
        tell(rest, how, sorted(map(list, found.items())))


def accept(server):
    free = threading.BoundedSemaphore(MAX_THREADS)

    def work(connection):
        try:
            with connection:
                serve(connection)
        except Exception as error:  # One bad connection must not stop the others.
            say(event="lost", what=f"a connection could not be read ({type(error).__name__})")
        finally:
            free.release()
            with turn:
                is_open[0] -= 1

    while True:
        select.select([server], [], [])
        if not free.acquire(blocking=False):
            say(event="lost", what="there were too many connections at once")
            free.acquire()
        with turn:
            connection, _ = server.accept()
            is_open[0] += 1
        threading.Thread(target=work, args=(connection,), daemon=True).start()


# --- The end of a step -------------------------------------------------------------------------------

def dropped():
    """How many connections and packets the system did not let through because there were too many."""
    with open("/proc/net/netstat", encoding="ascii") as file:
        fields, values = [line.split() for line in file if line.startswith("TcpExt:")]
    count = int(dict(zip(fields, values))["ListenDrops"])
    with open("/proc/net/stat/nf_conntrack", encoding="ascii") as file:
        fields, *processors = [line.split() for line in file]
    return count + sum(int(values[fields.index("drop")], 16) for values in processors)


def settle(servers, raw):
    """Waits until everything is read. The programs of the step are gone, and with them their connections."""
    until = time.monotonic() + 15
    while time.monotonic() < until:
        with turn:
            if not is_open[0] and not select.select([raw, *servers], [], [], 0)[0]:
                break
        time.sleep(0.005)
    else:
        say(event="lost", what="some connections did not come to an end")
    # The system counts the packets for this socket from the last question on.
    _, missed = struct.unpack("II", raw.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    now = dropped()
    if missed or now != settle.dropped:
        say(event="lost", what="more was sent at once than could be read")
    settle.dropped = now
    say(event="settled")


def main():
    work, servers = [], []
    for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        server = socket.socket(family, socket.SOCK_STREAM)
        # Urgent bytes would otherwise be left out.
        server.setsockopt(socket.SOL_SOCKET, socket.SO_OOBINLINE, 1)
        udp = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
            udp.setsockopt(socket.IPPROTO_IPV6, IPV6_FREEBIND, 1)
        else:
            udp.setsockopt(socket.IPPROTO_IP, 8, 1)  # IP_PKTINFO
        server.bind((address, 9))
        server.listen(1024)
        udp.bind((address, 53))
        servers.append(server)
        work += [(accept, server), (serve_names, udp)]
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
    raw.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 64 << 20)
    raw.bind(("lo", 0))
    work.append((watch_packets, raw))
    settle.dropped = dropped()
    user = int(sys.argv[1])
    os.setgroups([])
    os.setresgid(user, user, user)
    os.setresuid(user, user, user)
    for function, server in work:
        threading.Thread(target=function, args=(server,), daemon=True).start()
    say(event="ready")
    # Until the recorder closes it.
    for _ in sys.stdin:
        settle(servers, raw)


secrets = {name: list(variants(value)) for name, value in json.loads(sys.stdin.readline()).items()}
main()
