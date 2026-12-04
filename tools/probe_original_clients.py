#!/usr/bin/env python3
"""Bounded software-client lifecycle probe against the original control node."""
import os, fcntl, struct, json, ctypes as C, pathlib, time, sys

R = pathlib.Path(__file__).resolve().parent.parent


def _read_module_version(module_name: str) -> str:
    path = pathlib.Path('/sys/module') / module_name / 'version'
    try:
        return path.read_text(encoding='utf-8').strip()
    except OSError:
        return 'unloaded'


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    node = args[0] if args else '/dev/nvidiactl'
    records = []

    def ioctl(fd, label, n, b):
        fcntl.ioctl(fd, 0xc0004600 | (len(b) << 16) | n, b, True)
        status = struct.unpack_from('<I', b, {0x2b: 40, 0x2a: 28, 0x29: 12}[n])[0]
        records.append({'label': label, 'status': status, 'response': b.hex()})
        return status

    fd = None
    fd2 = None
    handles = []
    try:
        fd = os.open(node, os.O_RDWR)
        fd2 = os.open(node, os.O_RDWR)
        out = C.c_uint32(0)
        b = bytearray(48)
        struct.pack_into('<Q', b, 16, C.addressof(out))
        if ioctl(fd, 'create_root_output_parameter', 0x2b, b) != 0:
            raise RuntimeError('create_root_output_parameter failed')
        h = struct.unpack_from('<I', b, 8)[0]
        handles.append(h)
        records[-1]['parameter'] = out.value
        if out.value != h:
            raise RuntimeError(f'output parameter {out.value:#x} != handle {h:#x}')
        f = bytearray(struct.pack('<IIII', h, h, 0xfffffff0, 0))
        ioctl(fd, 'free_unknown_object', 0x29, f)
        c = bytearray(struct.pack('<IIIIQII', h, h, 0, 0, 0, 0, 0))
        ioctl(fd, 'same_file_unknown_control', 0x2a, c)
        c = bytearray(struct.pack('<IIIIQII', h, h, 0, 0, 0, 0, 0))
        ioctl(fd2, 'other_file_same_process_unknown_control', 0x2a, c)
        for descriptor, label in [(fd, 'same_file_root_class_query'), (fd2, 'other_file_root_class_query')]:
            payload = (C.c_uint32 * 4)(h, 2, 0, 0)
            c = bytearray(struct.pack('<IIIIQII', h, h, 0xd02, 0, C.addressof(payload), 16, 0))
            ioctl(descriptor, label, 0x2a, c)
            records[-1]['parameter_words'] = list(payload)
        f = bytearray(struct.pack('<IIII', h, 0xdeadbeef, h, 0))
        if ioctl(fd, 'free_root_unused_parent', 0x29, f) != 0:
            raise RuntimeError('free_root_unused_parent failed')
        handles.remove(h)
        f = bytearray(struct.pack('<IIII', h, 0, h, 0))
        ioctl(fd, 'double_free_root', 0x29, f)
    finally:
        if fd is not None:
            for h in list(handles):
                try:
                    ioctl(fd, 'cleanup_root', 0x29, bytearray(struct.pack('<IIII', h, 0, h, 0)))
                    handles.remove(h)
                except OSError:
                    pass
        if fd2 is not None:
            os.close(fd2)
        if fd is not None:
            os.close(fd)
    report = {
        'scope': 'Only owned software root-client requests on original nvidiactl; no GPU resources, memory mappings or hardware commands requested.',
        'device_node': node,
        'original_driver': _read_module_version('nvidia'),
        'records': records,
        'cleanup_handles_remaining': handles,
        'time_ns': time.time_ns(),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
