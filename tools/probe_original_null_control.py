#!/usr/bin/env python3
"""Bounded NULL-control transport probe. No GPU objects/commands are requested."""
import os, fcntl, struct, json, pathlib


def _read_module_version(module_name: str) -> str:
    try:
        return (pathlib.Path('/sys/module') / module_name / 'version').read_text(encoding='utf-8').strip()
    except OSError:
        return 'unloaded'


def main():
    node = os.environ.get('NV_RS_NODE', '/dev/nvidiactl')
    records = []
    fd = os.open(node, os.O_RDWR)
    try:
        for command in [0, 0x20800000, 0x4000]:
            for pointer, size, flags in [(0, 0, 0), (0, 4, 0), (0xffffffffffffffff, 4, 0), (0xffffffffffffffff, 4, 1)]:
                b = bytearray(struct.pack('<IIIIQII', 0xdeadbeef, 0xdeadbeef, command, flags, pointer, size, 0xa5a5a5a5))
                rc = 0
                try:
                    fcntl.ioctl(fd, 0xc020462a, b, True)
                except OSError as e:
                    rc = e.errno
                records.append(dict(command=hex(command), pointer=hex(pointer), size=size, flags=flags, linux_errno=rc, NV_status=struct.unpack_from('<I', b, 28)[0], response=b.hex()))
    finally:
        os.close(fd)
    module_name = 'nvidia_rs' if node == '/dev/nvidia-rsctl' else 'nvidia'
    print(json.dumps(dict(scope='NULL controls only; no resource allocations or GPU commands', version=_read_module_version(module_name), records=records), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
