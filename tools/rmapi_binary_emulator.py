"""Loader and call machinery shared by the RM API instruction oracles.

The whole original object is mapped and relocated, so no callee is chosen by
hand. Undefined symbols (the open kernel interface layer) get one address each;
a harness installs fixtures on the ones its path reaches and every other one
raises. No hardware and no kernel are involved.
"""
import bisect
import hashlib
import os
from pathlib import Path
import struct
import warnings

warnings.filterwarnings("ignore", category=UserWarning)
from elftools.elf.elffile import ELFFile  # noqa: E402
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc, UcError  # noqa: E402
from unicorn.x86_const import (UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10,  # noqa: E402
                               UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
                               UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX,
                               UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP,
                               UC_X86_REG_RSI, UC_X86_REG_RSP)

ROOT = Path(__file__).resolve().parents[1]
DIGEST = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
_DEFAULT_ORIGINALS = (
    Path("/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary"),
    Path("/usr/src/nvidia-580.178.04/nvidia/nv-kernel.o_binary"),
    Path("/usr/src/nvidia-srv-580.178.04/nvidia/nv-kernel.o_binary"),
)


def _matches_digest(path: Path) -> bool:
    try:
        hasher = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                hasher.update(chunk)
        return hasher.hexdigest() == DIGEST
    except OSError:
        return False


def _resolve_original() -> Path:
    override = os.environ.get("NV_KERNEL_O_BINARY")
    if override:
        return Path(override)
    first_existing = None
    for path in _DEFAULT_ORIGINALS:
        if not path.is_file():
            continue
        if first_existing is None:
            first_existing = path
        if _matches_digest(path):
            return path
    return first_existing or _DEFAULT_ORIGINALS[0]


ORIGINAL = _resolve_original()
BASES = {".text": 0x10000000, ".data": 0x20000000, ".rodata": 0x30000000, ".bss": 0x38000000}
EXT, HEAP, STACK, STOP = 0x08000000, 0x40000000, 0x4c000000, 0x4d000000
HEAP_SIZE = 0xb000000
CONTINUE = STOP + 0x100
ARGS = (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8,
        UC_X86_REG_R9)
THUNKS = {"rax": UC_X86_REG_RAX, "rbx": UC_X86_REG_RBX, "rcx": UC_X86_REG_RCX,
          "rdx": UC_X86_REG_RDX, "rsi": UC_X86_REG_RSI, "rdi": UC_X86_REG_RDI,
          "r8": UC_X86_REG_R8, "r9": UC_X86_REG_R9, "r10": UC_X86_REG_R10,
          "r11": UC_X86_REG_R11, "r12": UC_X86_REG_R12, "r13": UC_X86_REG_R13,
          "r14": UC_X86_REG_R14, "r15": UC_X86_REG_R15}
MASK = (1 << 64) - 1


class Emulator:
    def __init__(self):
        raw = ORIGINAL.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == DIGEST
        with ORIGINAL.open("rb") as stream:
            elf = ELFFile(stream)
            index = {section.name: number for number, section in enumerate(elf.iter_sections())}
            sections = {name: bytearray(elf.get_section_by_name(name).data()) if name != ".bss"
                        else bytearray(elf.get_section_by_name(name)["sh_size"])
                        for name in BASES}
            symbol_bytes = elf.get_section_by_name(".symtab").data()
            strings = elf.get_section_by_name(".strtab").data()
            relocations = {name: elf.get_section_by_name(".rela" + name).data()
                           for name in (".text", ".data", ".rodata")}
        section_base = {index[name]: base for name, base in BASES.items()}
        symbols, self.by_name, self.externals, functions = [], {}, {}, []
        for name_offset, info, _other, section, value, size in struct.iter_unpack(
                "<IBBHQQ", symbol_bytes):
            name = strings[name_offset:strings.index(b"\0", name_offset)].decode()
            address = None
            if section == 0 and name:
                address = self.externals.setdefault(name, EXT + 0x100 + 16 * len(self.externals))
            elif section in section_base:
                address = section_base[section] + value
                if name:
                    self.by_name[name] = address
                if info & 15 == 2 and section == index[".text"]:
                    functions.append((address, size, name))
            symbols.append(address)
        functions.sort()
        self.functions = functions
        self.starts = [entry[0] for entry in functions]
        self.entry_names = {}
        for address, _size, name in functions:
            # Prefer the primary symbol over a ".cold" partition at the same address.
            if address not in self.entry_names or not name.endswith(".cold"):
                self.entry_names[address] = name
        for name, blob in relocations.items():
            data, base = sections[name], BASES[name]
            for offset, info, addend in struct.iter_unpack("<QQq", blob):
                kind, target = info & 0xffffffff, symbols[info >> 32]
                if target is None:
                    continue
                if kind == 1:
                    struct.pack_into("<Q", data, offset, (target + addend) & MASK)
                elif kind in (2, 4):
                    struct.pack_into("<i", data, offset, target + addend - (base + offset))
                elif kind == 10:
                    struct.pack_into("<I", data, offset, target + addend)
                else:
                    assert kind == 11, kind
                    struct.pack_into("<i", data, offset, target + addend)
        self.cpu = Uc(UC_ARCH_X86, UC_MODE_64)
        for name, base in BASES.items():
            self.cpu.mem_map(base, (len(sections[name]) + 0xfff) & ~0xfff)
            self.cpu.mem_write(base, bytes(sections[name]))
        for base, size in ((EXT, 0x10000), (HEAP, HEAP_SIZE), (STACK, 0x100000), (STOP, 0x1000)):
            self.cpu.mem_map(base, size)
        self.pristine = {name: bytes(sections[name]) for name in (".data", ".bss")}
        self.heap = HEAP
        self.calls = []
        self.handlers = {}
        self.continuations = []
        for name, address in self.externals.items():
            if name.startswith("__x86_indirect_thunk_"):
                register = THUNKS[name.rsplit("_", 1)[1]]
                self.cpu.hook_add(UC_HOOK_CODE, lambda emu, pc, size, register: emu.reg_write(
                    UC_X86_REG_RIP, emu.reg_read(register)), register, begin=address, end=address)
        self.cpu.hook_add(UC_HOOK_CODE, self._unexpected, begin=EXT, end=EXT + 0x10000)
        self.cpu.hook_add(UC_HOOK_CODE, self._resume, begin=CONTINUE, end=CONTINUE)

    # Memory helpers.
    def q(self, address):
        return struct.unpack("<Q", self.cpu.mem_read(address, 8))[0]

    def d(self, address):
        return struct.unpack("<I", self.cpu.mem_read(address, 4))[0]

    def b(self, address):
        return self.cpu.mem_read(address, 1)[0]

    def wq(self, address, value):
        self.cpu.mem_write(address, struct.pack("<Q", value & MASK))

    def wd(self, address, value):
        self.cpu.mem_write(address, struct.pack("<I", value & 0xffffffff))

    def wb(self, address, value):
        self.cpu.mem_write(address, bytes([value & 0xff]))

    def read(self, address, size):
        return bytes(self.cpu.mem_read(address, size))

    def write(self, address, data):
        self.cpu.mem_write(address, bytes(data))

    def text(self, address, limit=256):
        return self.read(address, limit).split(b"\0")[0].decode(errors="replace")

    def allocate(self, size, fill=0):
        address = self.heap
        self.heap += (size + 0x1f) & ~0xf
        assert self.heap < HEAP + HEAP_SIZE, "fixture heap exhausted"
        self.cpu.mem_write(address, bytes([fill]) * size)
        return address

    def reset(self):
        """Restore .data and .bss and empty the fixture heap."""
        for name, content in self.pristine.items():
            self.cpu.mem_write(BASES[name], content)
        self.heap = HEAP
        self.calls.clear()
        self.continuations.clear()

    def function_at(self, address):
        position = bisect.bisect_right(self.starts, address) - 1
        if position >= 0:
            start, size, name = self.functions[position]
            if start <= address < start + max(size, 1):
                return name
        return None

    # Control flow.
    def leave(self, value=0):
        rsp = self.cpu.reg_read(UC_X86_REG_RSP)
        self.cpu.reg_write(UC_X86_REG_RSP, rsp + 8)
        self.cpu.reg_write(UC_X86_REG_RAX, value & MASK)
        self.cpu.reg_write(UC_X86_REG_RIP, self.q(rsp))

    def call(self, target, *arguments, stack=()):
        for register, argument in zip(ARGS, arguments):
            self.cpu.reg_write(register, argument & MASK)
        rsp = (STACK + 0xf0000 - 8 * len(stack)) & ~0xf
        rsp -= 8
        self.cpu.reg_write(UC_X86_REG_RSP, rsp)
        # The object code keeps locals on a second stack addressed through RBP.
        self.cpu.reg_write(UC_X86_REG_RBP, STACK + 0x80000)
        self.wq(rsp, STOP)
        for number, value in enumerate(stack):
            self.wq(rsp + 8 + 8 * number, value)
        start = target if isinstance(target, int) else self.by_name[target]
        try:
            self.cpu.emu_start(start, STOP)
        except UcError as error:
            pc = self.cpu.reg_read(UC_X86_REG_RIP)
            raise RuntimeError(
                f"{error} at {pc:#x} {self.function_at(pc)} after {self.calls[-16:]}") from error
        assert self.cpu.reg_read(UC_X86_REG_RIP) == STOP, target
        return self.cpu.reg_read(UC_X86_REG_RAX)

    def nested(self, target, arguments, after):
        """Enter an original function from a fixture and resume the caller afterwards."""
        rsp = self.cpu.reg_read(UC_X86_REG_RSP) - 8
        self.cpu.reg_write(UC_X86_REG_RSP, rsp)
        self.wq(rsp, CONTINUE)
        for register, argument in zip(ARGS, arguments):
            self.cpu.reg_write(register, argument & MASK)
        self.cpu.reg_write(UC_X86_REG_RIP,
                           target if isinstance(target, int) else self.by_name[target])
        self.continuations.append(after)

    def _resume(self, emu, pc, size, unused):
        value = self.continuations.pop()(emu.reg_read(UC_X86_REG_RAX))
        if value is not None:
            self.leave(value)

    def address_of(self, name):
        return self.externals[name] if name in self.externals else self.by_name[name]

    def install(self, name, handler):
        """Replace `name` (a symbol or an address) by a fixture taking the six register
        arguments. Returning None means the fixture redirected control itself."""
        address = name if isinstance(name, int) else self.address_of(name)
        if not isinstance(name, int):
            self.handlers[name] = handler

        def run(emu, pc, size, unused):
            value = handler([emu.reg_read(register) for register in ARGS])
            if value is not None:
                self.leave(value)
        return self.cpu.hook_add(UC_HOOK_CODE, run, begin=address, end=address)

    def stack_argument(self, number):
        """Argument `number` (0-based, after the six register arguments) inside a fixture."""
        return self.q(self.cpu.reg_read(UC_X86_REG_RSP) + 8 + 8 * number)

    def trace_calls(self):
        def record(emu, address, size, unused):
            name = self.entry_names.get(address)
            if name:
                self.calls.append(name)
                del self.calls[:-256]
        self.cpu.hook_add(UC_HOOK_CODE, record, begin=BASES[".text"],
                          end=BASES[".text"] + 0x8000000)

    def _unexpected(self, emu, address, size, unused):
        for name, target in self.externals.items():
            if target == address and name not in self.handlers and not name.startswith("__x86"):
                raise AssertionError(f"unexpected external {name} after {self.calls[-12:]}")
