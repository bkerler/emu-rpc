"""Shared architecture register name resolution helpers."""

from __future__ import annotations

try:
    from unicorn import (
        UC_ARCH_ARM,
        UC_ARCH_ARM64,
        UC_ARCH_MIPS,
        UC_ARCH_X86,
        UC_MODE_64,
    )

    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False
    UC_ARCH_ARM = None
    UC_ARCH_ARM64 = None
    UC_ARCH_MIPS = None
    UC_ARCH_X86 = None
    UC_MODE_64 = None


def build_reg_maps() -> dict[str, dict[str, int]]:
    """Build architecture-keyed mappings from register names to Unicorn constants.

    Usage:
        build_reg_maps()
    """
    maps: dict[str, dict[str, int]] = {}
    if not HAS_UNICORN:
        return maps

    import unicorn.arm64_const as arm64
    import unicorn.arm_const as arm
    import unicorn.mips_const as mips
    import unicorn.x86_const as x86

    maps["arm"] = {}
    for i in range(16):
        const = getattr(arm, f"UC_ARM_REG_R{i}", None)
        if const is not None:
            maps["arm"][f"R{i}"] = const
    maps["arm"].update(
        {
            "SB": arm.UC_ARM_REG_R9,
            "SL": arm.UC_ARM_REG_R10,
            "FP": arm.UC_ARM_REG_FP,
            "IP": arm.UC_ARM_REG_IP,
            "SP": arm.UC_ARM_REG_SP,
            "LR": arm.UC_ARM_REG_LR,
            "PC": arm.UC_ARM_REG_PC,
            "CPSR": arm.UC_ARM_REG_CPSR,
        }
    )

    maps["aarch64"] = {}
    for i in range(31):
        const = getattr(arm64, f"UC_ARM64_REG_X{i}", None)
        if const is not None:
            maps["aarch64"][f"X{i}"] = const
        w_const = getattr(arm64, f"UC_ARM64_REG_W{i}", None)
        if w_const is not None:
            maps["aarch64"][f"W{i}"] = w_const
    maps["aarch64"].update(
        {
            "SP": arm64.UC_ARM64_REG_SP,
            "LR": arm64.UC_ARM64_REG_LR,
            "PC": arm64.UC_ARM64_REG_PC,
            "FP": arm64.UC_ARM64_REG_FP,
            "NZCV": arm64.UC_ARM64_REG_NZCV,
        }
    )

    maps["x86_32"] = {}
    for name in [
        "EAX",
        "EBX",
        "ECX",
        "EDX",
        "ESI",
        "EDI",
        "EBP",
        "ESP",
        "EIP",
        "EFLAGS",
    ]:
        const = getattr(x86, f"UC_X86_REG_{name}", None)
        if const is not None:
            maps["x86_32"][name] = const
    maps["x86_32"]["PC"] = x86.UC_X86_REG_EIP
    maps["x86_32"]["SP"] = x86.UC_X86_REG_ESP

    maps["x86_64"] = {}
    for name in [
        "RAX",
        "RBX",
        "RCX",
        "RDX",
        "RSI",
        "RDI",
        "RBP",
        "RSP",
        "RIP",
        "R8",
        "R9",
        "R10",
        "R11",
        "R12",
        "R13",
        "R14",
        "R15",
        "EFLAGS",
    ]:
        const = getattr(x86, f"UC_X86_REG_{name}", None)
        if const is not None:
            maps["x86_64"][name] = const
    maps["x86_64"]["PC"] = x86.UC_X86_REG_RIP
    maps["x86_64"]["SP"] = x86.UC_X86_REG_RSP

    maps["mips"] = {}
    for i in range(32):
        const = getattr(mips, f"UC_MIPS_REG_{i}", None)
        if const is not None:
            maps["mips"][f"GPR{i}"] = const
            maps["mips"][f"R{i}"] = const
    maps["mips"].update(
        {
            "SP": mips.UC_MIPS_REG_SP,
            "PC": mips.UC_MIPS_REG_PC,
            "LR": mips.UC_MIPS_REG_RA,
            "RA": mips.UC_MIPS_REG_RA,
            "GP": mips.UC_MIPS_REG_GP,
        }
    )

    return maps


REG_MAPS = build_reg_maps()


def arch_map_key(arch, mode) -> str | None:
    """Return the register map key for a Unicorn arch/mode pair.

    Usage:
        arch_map_key(arch, mode)
    """
    if arch == UC_ARCH_ARM:
        return "arm"
    if arch == UC_ARCH_ARM64:
        return "aarch64"
    if arch == UC_ARCH_X86:
        return "x86_64" if mode == UC_MODE_64 else "x86_32"
    if arch == UC_ARCH_MIPS:
        return "mips"
    return None


def resolve_reg_name(arch, mode, reg) -> int:
    """Resolve an integer register ID or string name to a Unicorn constant.

    Usage:
        resolve_reg_name(arch, mode, reg)
    """
    if isinstance(reg, int):
        return reg
    name = str(reg).strip().upper()
    key = arch_map_key(arch, mode)
    if key and key in REG_MAPS and name in REG_MAPS[key]:
        return REG_MAPS[key][name]

    if HAS_UNICORN:
        import unicorn
        import unicorn.arm64_const as arm64
        import unicorn.arm_const as arm
        import unicorn.mips_const as mips
        import unicorn.x86_const as x86

        for mod in (unicorn, arm, arm64, x86, mips):
            if hasattr(mod, name):
                return getattr(mod, name)

    raise ValueError(f"Unknown register: {reg} for arch {key}")


def arm_gpr_const(index: int) -> int:
    """Return the Unicorn ARM register constant for architectural register 0..15.

    Usage:
        arm_gpr_const(index)
    """
    if not 0 <= index <= 15:
        raise ValueError(f"ARM register index out of range: {index}")
    arm_map = REG_MAPS.get("arm", {})
    if index == 13:
        return arm_map["SP"]
    if index == 14:
        return arm_map["LR"]
    if index == 15:
        return arm_map["PC"]
    return arm_map[f"R{index}"]


def arm64_gpr_const(index: int) -> int | None:
    """Return the Unicorn AArch64 X register constant for 0..30, or None for XZR (31).

    Usage:
        arm64_gpr_const(index)
    """
    if index == 31:
        return None
    if not 0 <= index <= 30:
        raise ValueError(f"AArch64 register index out of range: {index}")
    return REG_MAPS["aarch64"][f"X{index}"]
