"""Bare-metal ARM CP15 and AArch64 MRS/MSR system register shadowing."""

from __future__ import annotations

import struct

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INSN_INVALID, UC_HOOK_INTR

from Library.registers import arm64_gpr_const, arm_gpr_const

# Default ARM32 CP15 registers keyed by (CRn, CRm, op2).
DEFAULT_ARM_CP15 = {
    (0, 0, 0): ("MIDR", 0x410FD030),
    (0, 0, 5): ("MPIDR", 0x80000000),
    (1, 0, 0): ("SCTLR", 0x00C50078),
    (1, 0, 1): ("ACTLR", 0x00000000),
    (2, 0, 0): ("TTBR0", 0x00000000),
    (2, 0, 1): ("TTBR1", 0x00000000),
    (2, 0, 2): ("TTBCR", 0x00000000),
    (3, 0, 0): ("DACR", 0x55555555),
    (12, 0, 0): ("VBAR", 0x00000000),
    (12, 0, 2): ("RMR_EL3", 0x00000000),
    (13, 0, 1): ("CONTEXTID", 0x00000000),
    (13, 0, 2): ("TPIDRURW", 0x00000000),
    (13, 0, 3): ("TPIDRURO", 0x00000000),
    (13, 0, 4): ("TPIDRPRW", 0x00000000),
}

ARM_CP15_NAMES = {name: key for key, (name, _) in DEFAULT_ARM_CP15.items()}

# Default ARM32 CP14 debug registers keyed by ("cp14", op1, CRn, CRm, op2).
DEFAULT_ARM_CP14 = {
    ("cp14", 0, 0, 0, 0): ("DBGDIDR", 0x03516D00),
    ("cp14", 0, 0, 2, 2): ("DBGDSCRext", 0x00000000),
    ("cp14", 0, 0, 7, 0): ("DBGVCR", 0x00000000),
    ("cp14", 0, 0, 0, 4): ("DBGBVR0", 0x00000000),
    ("cp14", 0, 0, 0, 5): ("DBGBCR0", 0x00000000),
    ("cp14", 0, 7, 14, 6): ("DBGAUTHSTATUS", 0x000000FF),
}

ARM_CP14_NAMES = {name.upper(): key for key, (name, _) in DEFAULT_ARM_CP14.items()}

# Common AArch64 system registers keyed by (op0, op1, CRn, CRm, op2).
DEFAULT_AARCH64_SYSREGS = {
    (3, 0, 0, 0, 0): ("MIDR_EL1", 0x410FD030),
    (3, 0, 0, 0, 5): ("MPIDR_EL1", 0x80000000),
    (3, 0, 1, 0, 0): ("SCTLR_EL1", 0x00C50838),
    (3, 0, 1, 0, 2): ("CPACR_EL1", 0x00300000),
    (3, 0, 12, 0, 0): ("VBAR_EL1", 0x00000000),
    (3, 4, 1, 0, 0): ("SCTLR_EL2", 0x00000000),
    (3, 4, 1, 1, 0): ("HCR_EL2", 0x80000000),
    (3, 4, 3, 0, 0): ("DACR32_EL2", 0x55555555),
    (3, 4, 12, 0, 0): ("VBAR_EL2", 0x00000000),
    (3, 6, 1, 0, 0): ("SCTLR_EL3", 0x00C50838),
    (3, 6, 1, 1, 0): ("SCR_EL3", 0x00000001),
    (3, 6, 1, 1, 2): ("CPTR_EL3", 0x00000000),
    (3, 6, 4, 0, 0): ("SPSR_EL3", 0x00000000),
    (3, 6, 4, 0, 1): ("ELR_EL3", 0x00000000),
    (3, 6, 12, 0, 0): ("VBAR_EL3", 0x00000000),
    (3, 6, 12, 0, 2): ("RMR_EL3", 0x00000000),
}

AARCH64_SYSREG_NAMES = {name: key for key, (name, _) in DEFAULT_AARCH64_SYSREGS.items()}


def decode_arm_coproc(word: int, coprocs=(15, 14)) -> dict | None:
    """Decode an ARM32 MCR/MRC coprocessor instruction (CP14 or CP15), or None.

    Usage:
        decode_arm_coproc(word, coprocs=(15, 14))
    """
    # ARM MRC/MCR: bits[27:24] == 0b1110, bit[4] == 1
    if ((word >> 24) & 0xF) != 0xE:
        return None
    if not (word & 0x10):
        return None
    coproc = (word >> 8) & 0xF
    if coproc not in coprocs:
        return None
    op1 = (word >> 21) & 0x7
    is_read = bool((word >> 20) & 1)
    crn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    op2 = (word >> 5) & 0x7
    crm = word & 0xF
    key = (crn, crm, op2) if coproc == 15 else ("cp14", op1, crn, crm, op2)
    return {
        "coproc": coproc,
        "op1": op1,
        "crn": crn,
        "crm": crm,
        "op2": op2,
        "rt": rt,
        "is_read": is_read,
        "key": key,
    }


def decode_arm_cp15(word: int) -> dict | None:
    """Decode an ARM32 MCR/MRC p15 instruction word, or return None.

    Usage:
        decode_arm_cp15(word)
    """
    return decode_arm_coproc(word, coprocs=(15,))


def decode_arm_cp14(word: int) -> dict | None:
    """Decode an ARM32 MCR/MRC p14 debug instruction word, or return None.

    Usage:
        decode_arm_cp14(word)
    """
    return decode_arm_coproc(word, coprocs=(14,))


def decode_aarch64_sysreg(word: int) -> dict | None:
    """Decode an AArch64 MSR/MRS system-register move instruction, or return None.

    Usage:
        decode_aarch64_sysreg(word)
    """
    # Strictly MSR (0xD5100000) and MRS (0xD5300000); leaves barriers/hints untouched.
    if (word & 0xFFD00000) not in (0xD5100000, 0xD5300000):
        return None
    is_read = bool(word & 0x00200000)
    op0 = 2 | ((word >> 19) & 1)
    op1 = (word >> 16) & 0x7
    crn = (word >> 12) & 0xF
    crm = (word >> 8) & 0xF
    op2 = (word >> 5) & 0x7
    rt = word & 0x1F
    return {
        "op0": op0,
        "op1": op1,
        "crn": crn,
        "crm": crm,
        "op2": op2,
        "rt": rt,
        "is_read": is_read,
        "key": (op0, op1, crn, crm, op2),
    }


class SysRegModel:
    """Shadow/skip model for ARM32 CP15 and AArch64 MRS/MSR system registers."""

    def __init__(self, arch, mode: str = "off", initial_regs=None):
        """Create a system-register model for one architecture backend.

        Usage:
            SysRegModel(arch, mode="off", initial_regs=None)
        """
        if mode not in ("off", "skip", "shadow"):
            raise ValueError(f"Unsupported sysreg mode: {mode!r}")
        self.arch = arch
        self.mode = mode
        self.shadow: dict[tuple, int] = {}
        self.names: dict[tuple, str] = {}
        self.writes: list[dict] = []
        self.trace: list[dict] = []
        self._callbacks: list = []
        self.reads_count = 0
        self.writes_count = 0
        self.skipped_count = 0
        self.modelled_sites = 0
        self.skipped_sites = 0
        self._hooked_addrs: set[int] = set()
        self._engine = None
        self._inv_hook = None
        self._intr_hook = None
        self._code_hooks: list[int] = []
        self._stop_on_regs: set[str] = set()

        if arch == UC_ARCH_ARM:
            for key, (name, default_val) in DEFAULT_ARM_CP15.items():
                self.names[key] = name
                self.shadow[key] = default_val
            for key, (name, default_val) in DEFAULT_ARM_CP14.items():
                self.names[key] = name
                self.shadow[key] = default_val
        elif arch == UC_ARCH_ARM64:
            for key, (name, default_val) in DEFAULT_AARCH64_SYSREGS.items():
                self.names[key] = name
                self.shadow[key] = default_val

        if initial_regs:
            for reg_spec, val in initial_regs.items():
                self.set_reg(reg_spec, int(val))

    def _normalize_key(self, reg_spec) -> tuple:
        """Normalize a register name or encoding tuple to its shadow key.

        Usage:
            _normalize_key(reg_spec)
        """
        if isinstance(reg_spec, (tuple, list)):
            if reg_spec and reg_spec[0] == "cp14":
                return ("cp14",) + tuple(int(v) for v in reg_spec[1:])
            return tuple(int(v) for v in reg_spec)
        name = str(reg_spec).strip().upper()
        if self.arch == UC_ARCH_ARM:
            if name in ARM_CP15_NAMES:
                return ARM_CP15_NAMES[name]
            if name in ARM_CP14_NAMES:
                return ARM_CP14_NAMES[name]
        if self.arch == UC_ARCH_ARM64 and name in AARCH64_SYSREG_NAMES:
            return AARCH64_SYSREG_NAMES[name]
        raise ValueError(f"Unknown system register: {reg_spec!r}")

    def on_access(self, callback) -> None:
        """Register an observer callback invoked on every sysreg read or write.

        The callback receives ``(pc, decoded, name, value)``.

        Usage:
            sysregs.on_access(callback)
        """
        self._callbacks.append(callback)

    def set_reg(self, reg_spec, value: int) -> None:
        """Set a shadow system register value by name or encoding tuple.

        Usage:
            set_reg(reg_spec, value)
        """
        key = self._normalize_key(reg_spec)
        self.shadow[key] = int(value)
        if key not in self.names and isinstance(reg_spec, str):
            self.names[key] = reg_spec.strip().upper()

    def get_reg(self, reg_spec, default: int = 0) -> int:
        """Read a shadow system register value by name or encoding tuple.

        Usage:
            get_reg(reg_spec, default=0)
        """
        key = self._normalize_key(reg_spec)
        return self.shadow.get(key, default)

    def stop_on_write(self, reg_name: str) -> None:
        """Request emulation to stop when a named system register is written.

        Usage:
            stop_on_write(reg_name)
        """
        self._stop_on_regs.add(str(reg_name).strip().upper())

    def _reg_label(self, key: tuple) -> str:
        """Return a human-readable register name for an encoding key.

        Usage:
            _reg_label(key)
        """
        if key in self.names:
            return self.names[key]
        if self.arch == UC_ARCH_ARM:
            if key and key[0] == "cp14":
                _, op1, crn, crm, op2 = key
                return f"p14_{op1}_c{crn}_c{crm}_{op2}"
            crn, crm, op2 = key
            return f"p15_c{crn}_c{crm}_{op2}"
        op0, op1, crn, crm, op2 = key
        return f"S{op0}_{op1}_C{crn}_C{crm}_{op2}"

    def _record_event(self, pc: int, decoded: dict, name: str, value: int) -> None:
        """Append one sysreg access to the bounded trace and notify observers.

        Usage:
            _record_event(pc, decoded, name, value)
        """
        if len(self.trace) < 2048:
            self.trace.append(
                {
                    "pc": pc,
                    "coproc": decoded.get("coproc", 0),
                    "read": bool(decoded["is_read"]),
                    "reg": name,
                    "key": list(decoded["key"]),
                    "value": value,
                }
            )
        for cb in self._callbacks:
            cb(pc, decoded, name, value)

    def apply_word(self, uc, pc: int, word: int, emu=None, advance_pc: bool = True) -> dict | None:
        """Decode and apply one ARM32 CP14/CP15 or AArch64 MRS/MSR instruction.

        Returns a dict describing the handled access, or ``None`` if ``word`` is
        not a recognized system-register instruction for this architecture.

        Usage:
            sysregs.apply_word(uc, pc, word, emu=None, advance_pc=True)
        """
        if self.arch == UC_ARCH_ARM:
            decoded = decode_arm_coproc(word, coprocs=(15, 14))
            if decoded is None:
                return None
            val = self._apply_arm_coproc(
                uc, pc, decoded, emu=emu, advance_pc=advance_pc
            )
            return {
                "coproc": decoded["coproc"],
                "read": decoded["is_read"],
                "name": self._reg_label(decoded["key"]),
                "key": decoded["key"],
                "op1": decoded["op1"],
                "crn": decoded["crn"],
                "crm": decoded["crm"],
                "op2": decoded["op2"],
                "value": val,
            }
        if self.arch == UC_ARCH_ARM64:
            decoded = decode_aarch64_sysreg(word)
            if decoded is None:
                return None
            val = self._apply_aarch64_sysreg(
                uc, pc, decoded, emu=emu, advance_pc=advance_pc
            )
            return {
                "read": decoded["is_read"],
                "name": self._reg_label(decoded["key"]),
                "key": decoded["key"],
                "value": val,
            }
        return None

    def _apply_arm_coproc(
        self, uc, pc: int, decoded: dict, emu=None, advance_pc: bool = True
    ) -> int:
        """Execute one decoded ARM32 CP14/CP15 instruction against shadow state.

        Usage:
            _apply_arm_coproc(uc, pc, decoded, emu=None, advance_pc=True)
        """
        key = decoded["key"]
        rt = decoded["rt"]
        is_read = decoded["is_read"]
        name = self._reg_label(key)
        val = self.shadow.get(key, 0) & 0xFFFFFFFF
        if self.mode in ("shadow", "off") and (key in self.shadow or not is_read):
            if is_read:
                if rt != 15:
                    uc.reg_write(arm_gpr_const(rt), val)
                self.reads_count += 1
            else:
                val = uc.reg_read(arm_gpr_const(rt)) & 0xFFFFFFFF if rt != 15 else 0
                self.shadow[key] = val
                self.writes_count += 1
                self.writes.append(
                    {"pc": pc, "reg": name, "key": list(key), "value": val}
                )
                if name in self._stop_on_regs and emu is not None:
                    emu.last_sysreg_stop = {"pc": pc, "reg": name, "value": val}
                    emu.stop()
            self._record_event(pc, decoded, name, val)
        else:
            if is_read and rt != 15:
                uc.reg_write(arm_gpr_const(rt), val)
            self.skipped_count += 1
            self._record_event(pc, decoded, name, val)
        if advance_pc:
            uc.reg_write(arm_gpr_const(15), (pc + 4) & 0xFFFFFFFF)
        return val

    def _apply_arm_cp15(self, uc, pc: int, decoded: dict, emu=None) -> bool:
        """Execute one decoded ARM32 CP15 instruction against the shadow state.

        Usage:
            _apply_arm_cp15(uc, pc, decoded, emu=None)
        """
        self._apply_arm_coproc(uc, pc, decoded, emu=emu, advance_pc=True)
        return True

    def _apply_aarch64_sysreg(
        self, uc, pc: int, decoded: dict, emu=None, advance_pc: bool = True
    ) -> int:
        """Execute one decoded AArch64 MRS/MSR instruction against the shadow state.

        Usage:
            _apply_aarch64_sysreg(uc, pc, decoded, emu=None, advance_pc=True)
        """
        from unicorn.arm64_const import UC_ARM64_REG_PC

        key = decoded["key"]
        rt = decoded["rt"]
        is_read = decoded["is_read"]
        reg_id = arm64_gpr_const(rt)
        name = self._reg_label(key)
        val = self.shadow.get(key, 0) & 0xFFFFFFFFFFFFFFFF
        if self.mode == "shadow":
            if is_read:
                if reg_id is not None:
                    uc.reg_write(reg_id, val)
                self.reads_count += 1
            else:
                val = 0 if reg_id is None else (uc.reg_read(reg_id) & 0xFFFFFFFFFFFFFFFF)
                self.shadow[key] = val
                self.writes_count += 1
                self.writes.append({"pc": pc, "reg": name, "key": list(key), "value": val})
                if name in self._stop_on_regs and emu is not None:
                    emu.last_sysreg_stop = {"pc": pc, "reg": name, "value": val}
                    emu.stop()
            self._record_event(pc, decoded, name, val)
        else:
            if is_read and reg_id is not None:
                uc.reg_write(reg_id, val)
            self.skipped_count += 1
            self._record_event(pc, decoded, name, val)
        if advance_pc:
            uc.reg_write(UC_ARM64_REG_PC, pc + 4)
        return val

    def attach(self, engine, emu=None) -> None:
        """Attach runtime UC_HOOK_INSN_INVALID / UC_HOOK_INTR handlers to Unicorn.

        Usage:
            attach(engine, emu=None)
        """
        if self.mode == "off" or engine is None or self._engine is engine:
            return
        self._engine = engine
        self._hooked_addrs.clear()
        self._code_hooks.clear()

        if self.arch == UC_ARCH_ARM:
            pc_reg = arm_gpr_const(15)

            def on_invalid(uc, _user_data):
                pc = uc.reg_read(pc_reg)
                try:
                    word = struct.unpack("<I", bytes(uc.mem_read(pc, 4)))[0]
                except Exception:
                    return False
                decoded = decode_arm_coproc(word, coprocs=(15, 14))
                if decoded is None:
                    return False
                return self._apply_arm_cp15(uc, pc, decoded, emu=emu)

            self._inv_hook = engine.hook_add(UC_HOOK_INSN_INVALID, on_invalid)

        elif self.arch == UC_ARCH_ARM64:
            from unicorn.arm64_const import UC_ARM64_REG_PC

            def on_intr(uc, _intno, _user_data):
                pc = uc.reg_read(UC_ARM64_REG_PC)
                try:
                    word = struct.unpack("<I", bytes(uc.mem_read(pc, 4)))[0]
                except Exception:
                    return
                decoded = decode_aarch64_sysreg(word)
                if decoded is None:
                    return
                self._apply_aarch64_sysreg(uc, pc, decoded, emu=emu)
                # Interrupt exits the current TB; emu.emulate() resumes at PC+4.
                uc.emu_stop()

            def on_invalid64(uc, _user_data):
                pc = uc.reg_read(UC_ARM64_REG_PC)
                try:
                    word = struct.unpack("<I", bytes(uc.mem_read(pc, 4)))[0]
                except Exception:
                    return False
                decoded = decode_aarch64_sysreg(word)
                if decoded is None:
                    return False
                self._apply_aarch64_sysreg(uc, pc, decoded, emu=emu)
                return True

            self._intr_hook = engine.hook_add(UC_HOOK_INTR, on_intr)
            self._inv_hook = engine.hook_add(UC_HOOK_INSN_INVALID, on_invalid64)

    def scan_code(self, engine, base: int, raw: bytes, emu=None) -> tuple[int, int]:
        """Install targeted hooks for CP15/sysreg instructions in a code buffer.

        Needed for instructions like ARM32 MIDR/SCTLR/TPIDR that Unicorn may
        execute natively or deliver to the guest undef vector instead of firing
        UC_HOOK_INSN_INVALID.

        Usage:
            scan_code(engine, base, raw, emu=None)
        """
        if self.mode == "off" or engine is None or not raw:
            return 0, 0
        modelled = 0
        skipped = 0
        if self.arch == UC_ARCH_ARM:
            for off in range(0, len(raw) - 3, 4):
                word = struct.unpack_from("<I", raw, off)[0]
                decoded = decode_arm_coproc(word, coprocs=(15, 14))
                if decoded is None:
                    continue
                addr = base + off
                if addr in self._hooked_addrs:
                    continue
                self._hooked_addrs.add(addr)
                if self.mode == "shadow" and decoded["key"] in self.shadow:
                    modelled += 1
                else:
                    skipped += 1

                def _cb(uc, _address, _size, _ud, _dec=decoded, _addr=addr):
                    if emu is not None and _addr in emu.emu.altFunc:
                        return
                    self._apply_arm_cp15(uc, _addr, _dec, emu=emu)

                h = engine.hook_add(UC_HOOK_CODE, _cb, begin=addr, end=addr)
                self._code_hooks.append(h)

        elif self.arch == UC_ARCH_ARM64:
            for off in range(0, len(raw) - 3, 4):
                word = struct.unpack_from("<I", raw, off)[0]
                decoded = decode_aarch64_sysreg(word)
                if decoded is None:
                    continue
                addr = base + off
                if addr in self._hooked_addrs:
                    continue
                self._hooked_addrs.add(addr)
                if self.mode == "shadow":
                    modelled += 1
                else:
                    skipped += 1

                def _cb64(uc, _address, _size, _ud, _dec=decoded, _addr=addr):
                    if emu is not None and _addr in emu.emu.altFunc:
                        return
                    self._apply_aarch64_sysreg(uc, _addr, _dec, emu=emu)

                h = engine.hook_add(UC_HOOK_CODE, _cb64, begin=addr, end=addr)
                self._code_hooks.append(h)

        self.modelled_sites += modelled
        self.skipped_sites += skipped
        return modelled, skipped

    def state(self) -> dict:
        """Return a JSON-serializable snapshot of shadow values and telemetry.

        Usage:
            state()
        """
        named_shadow = {
            self._reg_label(key): val for key, val in self.shadow.items()
        }
        return {
            "mode": self.mode,
            "shadow": named_shadow,
            "reads": self.reads_count,
            "writes_count": self.writes_count,
            "skipped": self.skipped_count,
            "modelled_sites": self.modelled_sites,
            "skipped_sites": self.skipped_sites,
            "writes": list(self.writes[-128:]),
            "trace": list(self.trace[-128:]),
        }
