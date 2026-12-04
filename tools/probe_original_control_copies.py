#!/usr/bin/env python3
"""Software root only: distinguish transport failure from nested-copy NV status."""
import ctypes as C, fcntl, os, struct, json, pathlib


def _read_module_version(module_name: str) -> str:
    try:
        return (pathlib.Path('/sys/module') / module_name / 'version').read_text(encoding='utf-8').strip()
    except OSError:
        return 'unloaded'


def main():
    fd = os.open('/dev/nvidiactl', os.O_RDWR)
    records = []
    root = 0
    try:
        try:
            top = bytearray(48)
            fcntl.ioctl(fd, 0xc030462b, top, True)
            if struct.unpack_from('<I', top, 40)[0] != 0:
                raise RuntimeError('root allocation failed')
            root = struct.unpack_from('<I', top, 8)[0]
            for label, client, target, pointer, size in [
                ('valid_target_bad_pointer', root, root, 0xffffffffffffffff, 16),
                ('missing_target_bad_pointer', root, 0xfffffff0, 0xffffffffffffffff, 16),
                ('bad_client_bad_pointer', 0, root, 0xffffffffffffffff, 16),
                ('valid_target_null', root, root, 0, 16),
                ('missing_target_wrong_size', root, 0xfffffff0, 0xffffffffffffffff, 15),
            ]:
                top = bytearray(struct.pack('<IIIIQII', client, target, 0xd02, 0, pointer, size, 0xa5a5a5a5))
                before = top.hex()
                err = 0
                try:
                    fcntl.ioctl(fd, 0xc020462a, top, True)
                except OSError as e:
                    err = e.errno
                records.append(dict(label=label, before=before, after=top.hex(), linux_errno=err, status=struct.unpack_from('<I', top, 28)[0]))
            libc = C.CDLL(None)
            libc.mmap.restype = C.c_void_p
            libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.munmap.argtypes = [C.c_void_p, C.c_size_t]
            address = libc.mmap(None, 4096, 3, 0x22, -1, 0)
            if address in (None, C.c_void_p(-1).value):
                raise OSError('mmap failed')
            try:
                for label, obj in [('readonly_output_root', root), ('readonly_output_missing', 0xfffffff0)]:
                    if libc.mprotect(address, 4096, 3) != 0:
                        raise OSError('mprotect(RW) failed')
                    C.memmove(address, struct.pack('<IIQ', obj, 2, 0xa5a5a5a5a5a5a5a5), 16)
                    if libc.mprotect(address, 4096, 1) != 0:
                        raise OSError('mprotect(RO) failed')
                    top = bytearray(struct.pack('<IIIIQII', root, root, 0xd02, 0, address, 16, 0xa5a5a5a5))
                    before = top.hex()
                    err = 0
                    try:
                        fcntl.ioctl(fd, 0xc020462a, top, True)
                    except OSError as e:
                        err = e.errno
                    records.append(dict(label=label, before=before, after=top.hex(), linux_errno=err, status=struct.unpack_from('<I', top, 28)[0], payload=C.string_at(address, 16).hex()))
            finally:
                if libc.munmap(address, 4096) != 0:
                    raise OSError('munmap failed')
        finally:
            if root:
                top = bytearray(struct.pack('<IIII', root, 0, root, 0))
                fcntl.ioctl(fd, 0xc0104629, top, True)
    finally:
        os.close(fd)
    print(json.dumps(dict(scope='Software root and root query only; no GPU resources', driver_version=_read_module_version('nvidia'), records=records), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
