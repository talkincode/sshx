"""One SSH exec session, no listening socket or persistent installation."""
import base64
import errno
import fcntl
import glob
import json
import os
import plistlib
import re
import select
import signal
import stat
import subprocess
import sys
import termios


def emit(**event):
    print(json.dumps(event, ensure_ascii=True, separators=(",", ":")), flush=True)


pending = bytearray()


def receive():
    while b"\n" not in pending:
        block = os.read(0, 8192)
        if not block:
            raise EOFError
        pending.extend(block)
        if len(pending) > 100000:
            raise ValueError
    line, _, rest = pending.partition(b"\n")
    pending[:] = rest
    if not line:
        raise EOFError
    return json.loads(line)


def linux_ports():
    pattern = re.compile(r"(tty(USB|ACM|S|AMA|THS|XRUSB|AP|O|HS)|rfcomm)[0-9]+")
    for name in sorted(os.listdir("/sys/class/tty")):
        if not pattern.fullmatch(name):
            continue
        path = "/dev/" + name
        node = os.path.realpath("/sys/class/tty/" + name + "/device")
        if not os.path.exists(node):
            continue
        p = dict(path=path)
        while node.startswith("/sys/"):
            def attr(key):
                try:
                    with open(node + "/" + key, encoding="utf-8", errors="replace") as f:
                        return f.read(512).strip()
                except OSError:
                    return ""
            if attr("bInterfaceNumber"):
                p["interface"] = attr("bInterfaceNumber")
            if attr("idVendor"):
                p.update(vid=attr("idVendor"), pid=attr("idProduct"),
                         product=attr("product"), serial_number=attr("serial"))
                break
            node = os.path.dirname(node)
        yield p


def mac_ports():
    raw = subprocess.check_output(
        ["/usr/sbin/ioreg", "-a", "-r", "-c", "IOSerialBSDClient", "-t", "-l", "-d1"],
        timeout=5)
    by_path = {}
    for node in plistlib.loads(raw):
        p = {}
        while node:
            if node.get("idVendor"):
                vid = "%04x" % node["idVendor"]
                pid = "%04x" % node.get("idProduct", 0)
                if ((node.get("USB Product Name") and "bInterfaceNumber" not in node)
                        or (vid, pid) != (p.get("vid"), p.get("pid"))):
                    p = dict(vid=vid, pid=pid)
                if node.get("USB Serial Number"):
                    p["serial_number"] = node["USB Serial Number"]
                if node.get("USB Product Name"):
                    p["product"] = node["USB Product Name"]
            if "bInterfaceNumber" in node:
                p["interface"] = str(node["bInterfaceNumber"])
            if "IOCalloutDevice" in node:
                by_path[node["IOCalloutDevice"]] = p
            node = node.get("IORegistryEntryChildren")
    for path in sorted(glob.glob("/dev/cu.*")):
        yield dict(by_path.get(path, {}), path=path)


def inventory():
    if sys.platform == "darwin":
        return mac_ports()
    if sys.platform == "linux":
        return linux_ports()
    raise NotImplementedError


def write_all(fd, data):
    global sent
    while data:
        readable, writable, _ = select.select([0], [fd], [])
        if readable and not writable:
            # Stop writing if the owner has disconnected.
            block = os.read(0, 8192)
            if not block:
                raise EOFError
            pending.extend(block)
            if len(pending) > 100000:
                raise ValueError
            continue
        try:
            n = os.write(fd, data)
        except BlockingIOError:
            continue
        if not n:
            raise OSError
        sent += n
        data = data[n:]


def pump(fd, cfg):
    emit(ready=True)
    if cfg["size"]:
        payload = base64.b64decode(receive(), validate=True)
        if len(payload) != cfg["size"]:
            raise ValueError
        write_all(fd, payload)
        emit(sent=sent)
    # SSH EOF releases the tty. A lease also covers silent network loss.
    while True:
        readable = [0] if b"\n" in pending else select.select([0, fd], [], [])[0]
        if 0 in readable:
            data = receive()
            signal.alarm(30)
            if data == "":
                emit(alive=True)
            elif cfg["interactive"]:
                write_all(fd, base64.b64decode(data, validate=True))
            else:
                raise ValueError
        if fd in readable:
            try:
                data = os.read(fd, 8192)
            except BlockingIOError:
                continue
            if not data:
                raise OSError
            emit(data=base64.b64encode(data).decode("ascii"))


def run():
    ports, devices = [], []
    for p in inventory():
        try:
            st = os.lstat(p["path"])
        except FileNotFoundError:
            continue
        if stat.S_ISCHR(st.st_mode):
            ports.append(p)
            devices.append(st)
    emit(version=1, ports=ports)
    cfg = receive()
    index = cfg["index"]
    # Only an index into this process's inventory crosses the wire.
    if not 0 <= index < len(ports):
        raise ValueError
    framing = cfg["framing"]
    speed = getattr(termios, "B" + str(cfg["baud"]), None)
    if speed is None:
        raise NotImplementedError
    flags = termios.CREAD | termios.CLOCAL | getattr(termios, "CS" + framing[0])
    if framing[1] != "N":
        flags |= termios.PARENB
    if framing[1] == "O":
        flags |= termios.PARODD
    if framing[2] == "2":
        flags |= termios.CSTOPB
    fd = os.open(ports[index]["path"], os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        if not os.path.samestat(devices[index], os.fstat(fd)):
            raise FileNotFoundError
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        saved = termios.tcgetattr(fd)
        raw = termios.tcgetattr(fd)
        raw[:6] = [termios.INPCK if framing[1] != "N" else 0, 0, flags, 0, speed, speed]
        raw[6][termios.VMIN], raw[6][termios.VTIME] = 1, 0
        fcntl.ioctl(fd, termios.TIOCEXCL)
        try:
            termios.tcsetattr(fd, termios.TCSANOW, raw)
            pump(fd, cfg)
        finally:
            try:
                termios.tcsetattr(fd, termios.TCSANOW, saved)
            finally:
                fcntl.ioctl(fd, termios.TIOCNXCL)
    finally:
        os.close(fd)


def expired(*_):
    raise TimeoutError


sent = 0
signal.signal(signal.SIGALRM, expired)
signal.alarm(30)
try:
    run()
except EOFError:
    emit(closed=True)
except (OSError, termios.error) as exc:
    kind = {errno.EBUSY: "busy", errno.EAGAIN: "busy", errno.ENOENT: "not_found",
            errno.ENXIO: "not_found", errno.EACCES: "permission", errno.EPERM: "permission",
            errno.EIO: "disconnected", errno.ENODEV: "disconnected"}.get(getattr(exc, "errno", None), "remote_io")
    if isinstance(exc, TimeoutError):
        kind = "timeout"
    if isinstance(exc, FileNotFoundError):
        kind = "not_found"
    emit(error=kind, sent=sent)
except NotImplementedError:
    emit(error="unsupported", sent=sent)
except Exception:
    emit(error="remote_io", sent=sent)
