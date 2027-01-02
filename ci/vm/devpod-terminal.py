"""Attach through kith exec as a desktop terminal would, before and after a reboot."""

import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time


def expect(terminal, text):
    end = time.monotonic() + 30
    received = bytearray()
    while text not in received:
        if not select.select([terminal], [], [], max(0, end - time.monotonic()))[0]:
            sys.exit(f"devpod: timed out waiting for {text!r}")
        try:
            data = os.read(terminal, 4096)
        except OSError:
            data = b""
        if not data:
            sys.exit(f"devpod: terminal closed before {text!r}")
        received.extend(data)
    return received


def main():
    start, *command = sys.argv[1:]
    terminal, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        process = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave)
    finally:
        os.close(slave)
    try:
        greeting = expect(terminal, b"session-ready")
        if start == "2" and b"restored-first" not in greeting:
            sys.exit("devpod: the resumed application lost the first message")
        message = b"first" if start == "1" else b"second"
        os.write(terminal, message + b"\r")
        # A terminal echo alone cannot satisfy this check.
        expect(terminal, b"accepted-" + message)
        os.write(terminal, b"\x02d")  # tmux prefix and detach
        if process.wait(timeout=15) != 0:
            sys.exit("devpod: detaching failed")
    finally:
        os.close(terminal)
        if process.poll() is None:
            process.kill()
            process.wait()


if __name__ == "__main__":
    main()
