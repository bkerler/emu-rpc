from io import BytesIO
from struct import unpack

from Library.utils import Logger


class ei_class_2e:
    """ELF class constants from the `e_ident[EI_CLASS]` field."""

    ELFCLASSNONE = 0x0
    ELFCLASS32 = 0x1
    ELFCLASS64 = 0x2
    ELFCLASSNUM = 0x3


class ei_data_e:
    """ELF endianness constants from the `e_ident[EI_DATA]` field."""

    ELFDATANONE = 0x0
    ELFDATA2LSB = 0x1
    ELFDATA2MSB = 0x2
    ELFDATANUM = 0x3


class ei_version_e:
    """ELF identification version constants."""

    E_NONE = 0x0
    E_CURRENT = 0x1
    E_NUM = 0x2


class ei_osabi_e:
    """ELF OS ABI constants from the identification header."""

    ELFOSABI_NONE = 0x0
    ELFOSABI_HPUX = 0x1
    ELFOSABI_NETBSD = 0x2
    ELFOSABI_LINUX = 0x3
    ELFOSABI_SOLARIS = 0x6
    ELFOSABI_AIX = 0x7
    ELFOSABI_IRIX = 0x8
    ELFOSABI_FREEBSD = 0x9
    ELFOSABI_TRU64 = 0xA
    ELFOSABI_MODESTO = 0xB
    ELFOSABI_OPENBSD = 0xC
    ELFOSABI_OPENVMS = 0xD
    ELFOSABI_NSK = 0xE
    ELFOSABI_AROS = 0xF
    ELFOSABI_ARM_AEABI = 0x40
    ELFOSABI_ARM = 0x61
    ELFOSABI_STANDALONE = 0xFF


class e_type:
    """ELF object file type constants."""

    ET_NONE = 0x0
    ET_REL = 0x1
    ET_EXEC = 0x2
    ET_DYN = 0x3
    ET_CORE = 0x4
    ET_LOOS = 0xFE00
    ET_SIE = 0xFE18
    ET_HIOS = 0xFEFF
    ET_LOPROC = 0xFF00
    ET_HIPROC = 0xFFFF


class e_machine:
    """ELF machine architecture constants."""

    EM_NONE = 0  # No machine
    EM_M32 = 1  # AT&T WE 32100
    EM_SPARC = 2  # SPARC
    EM_386 = 3  # Intel 80386
    EM_68K = 4  # Motorola 68000
    EM_88K = 5  # Motorola 88000
    reserved6 = 6  # Reserved for future use (was EM_486)
    EM_860 = 7  # Intel 80860
    EM_MIPS = 8  # MIPS I Architecture
    EM_S370 = 9  # IBM System/370 Processor
    EM_MIPS_RS3_LE = 10  # MIPS RS3000 Little-endian
    reserved11 = 11  # Reserved for future use
    reserved12 = 12  # Reserved for future use
    reserved13 = 13  # Reserved for future use
    reserved14 = 14  # Reserved for future use
    EM_PARISC = 15  # Hewlett-Packard PA-RISC
    reserved16 = 16  # Reserved for future use
    EM_VPP500 = 17  # Fujitsu VPP500
    EM_SPARC32PLUS = 18  # Enhanced instruction set SPARC
    EM_960 = 19  # Intel 80960
    EM_PPC = 20  # PowerPC
    EM_PPC64 = 21  # 64-bit PowerPC
    EM_S390 = 22  # IBM System/390 Processor
    reserved23 = 23  # Reserved for future use
    reserved24 = 24  # Reserved for future use
    reserved25 = 25  # Reserved for future use
    reserved26 = 26  # Reserved for future use
    reserved27 = 27  # Reserved for future use
    reserved28 = 28  # Reserved for future use
    reserved29 = 29  # Reserved for future use
    reserved30 = 30  # Reserved for future use
    reserved31 = 31  # Reserved for future use
    reserved32 = 32  # Reserved for future use
    reserved33 = 33  # Reserved for future use
    reserved34 = 34  # Reserved for future use
    reserved35 = 35  # Reserved for future use
    EM_V800 = 36  # NEC V800
    EM_FR20 = 37  # Fujitsu FR20
    EM_RH32 = 38  # TRW RH-32
    EM_RCE = 39  # Motorola RCE
    EM_ARM = 40  # Advanced RISC Machines ARM
    EM_ALPHA = 41  # Digital Alpha
    EM_SH = 42  # Hitachi SH
    EM_SPARCV9 = 43  # SPARC Version 9
    EM_TRICORE = 44  # Siemens TriCore embedded processor
    EM_ARC = 45  # Argonaut RISC Core, Argonaut Technologies Inc.
    EM_H8_300 = 46  # Hitachi H8/300
    EM_H8_300H = 47  # Hitachi H8/300H
    EM_H8S = 48  # Hitachi H8S
    EM_H8_500 = 49  # Hitachi H8/500
    EM_IA_64 = 50  # Intel IA-64 processor architecture
    EM_MIPS_X = 51  # Stanford MIPS-X
    EM_COLDFIRE = 52  # Motorola ColdFire
    EM_68HC12 = 53  # Motorola M68HC12
    EM_MMA = 54  # Fujitsu MMA Multimedia Accelerator
    EM_PCP = 55  # Siemens PCP
    EM_NCPU = 56  # Sony nCPU embedded RISC processor
    EM_NDR1 = 57  # Denso NDR1 microprocessor
    EM_STARCORE = 58  # Motorola Star*Core processor
    EM_ME16 = 59  # Toyota ME16 processor
    EM_ST100 = 60  # STMicroelectronics ST100 processor
    EM_TINYJ = 61  # Advanced Logic Corp. TinyJ embedded processor family
    EM_X86_64 = 62  # AMD x86-64 architecture
    EM_PDSP = 63  # Sony DSP Processor
    EM_PDP10 = 64  # Digital Equipment Corp. PDP-10
    EM_PDP11 = 65  # Digital Equipment Corp. PDP-11
    EM_FX66 = 66  # Siemens FX66 microcontroller
    EM_ST9PLUS = 67  # STMicroelectronics ST9+ 8/16 bit microcontroller
    EM_ST7 = 68  # STMicroelectronics ST7 8-bit microcontroller
    EM_68HC16 = 69  # Motorola MC68HC16 Microcontroller
    EM_68HC11 = 70  # Motorola MC68HC11 Microcontroller
    EM_68HC08 = 71  # Motorola MC68HC08 Microcontroller
    EM_68HC05 = 72  # Motorola MC68HC05 Microcontroller
    EM_SVX = 73  # Silicon Graphics SVx
    EM_ST19 = 75  # Digital VAX
    EM_CRIS = 76  # Axis Communications 32-bit embedded processor
    EM_JAVELIN = 77  # Infineon Technologies 32-bit embedded processor
    EM_FIREPATH = 78  # Element 14 64-bit DSP Processor
    EM_ZSP = 79  # LSI Logic 16-bit DSP Processor
    EM_MMIX = 80  # Donald Knuth's educational 64-bit processor
    EM_HUANY = 81  # Harvard University machine-independent object files
    EM_PRISM = 82  # SiTera Prism
    EM_AVR = 83  # Atmel AVR 8-bit microcontroller
    EM_FR30 = 84  # Fujitsu FR30
    EM_D10V = 85  # Mitsubishi D10V
    EM_D30V = 86  # Mitsubishi D30V
    EM_V850 = 87  # NEC v850
    EM_M32R = 88  # Mitsubishi M32R
    EM_MN10300 = 89  # Matsushita MN10300
    EM_MN10200 = 90  # Matsushita MN10200
    EM_PJ = 91  # picoJava
    EM_OPENRISC = 92  # OpenRISC 32-bit embedded processor
    EM_ARC_A5 = 93  # ARC Cores Tangent-A5
    EM_XTENSA = 94  # Tensilica Xtensa Architecture
    EM_VIDEOCORE = 95  # Alphamosaic VideoCore processor
    EM_TMM_GPP = 96  # Thompson Multimedia General Purpose Processor
    EM_NS32K = 97  # National Semiconductor 32000 series
    EM_TPC = 98  # Tenor Network TPC processor
    EM_SNP1K = 99  # Trebia SNP 1000 processor
    EM_ST200 = 100  # STMicroelectronics (www.st.com) ST200 microcontroller
    EM_IP2K = 101  # Ubicom IP2xxx microcontroller family
    EM_MAX = 102  # MAX Processor
    EM_CR = 103  # National Semiconductor CompactRISC microprocessor
    EM_F2MC16 = 104  # Fujitsu F2MC16
    EM_MSP430 = 105  # Texas Instruments embedded microcontroller msp430
    EM_BLACKFIN = 106  # Analog Devices Blackfin (DSP) processor
    EM_SE_C33 = 107  # S1C33 Family of Seiko Epson processors
    EM_SEP = 108  # Sharp embedded microprocessor
    EM_ARCA = 109  # Arca RISC Microprocessor
    EM_UNICORE = (
        110  # Microprocessor series from PKU-Unity Ltd. and MPRC of Peking University
    )


class p_type_e:
    """ELF program-header segment type constants."""

    PT_NULL = 0x0
    PT_LOAD = 0x1
    PT_DYNAMIC = 0x2
    PT_INERP = 0x3
    PT_NOTE = 0x4
    PT_SHLIB = 0x5
    PT_PHDR = 0x6
    PT_TLS = 0x7
    PT_NUM = 0x8
    PT_LOOS = 0x60000000
    PT_GNU_EH_FRAME = 0x6474E550
    PT_GNU_STACK = 0x6474E551
    PT_GNU_RELRO = 0x6474E552
    PT_LOSUNW = 0x6FFFFFFA
    PT_SUNWBSS = 0x6FFFFFFA
    PT_SUNWSTACK = 0x6FFFFFFB
    PT_HISUNW = 0x6FFFFFFF
    PT_HIOS = 0x6FFFFFFF
    PT_LOPROC = 0x70000000
    PT_HIPROC = 0x7FFFFFFF
    # ARM Sections
    PT_SHT_ARM_EXIDX = 0x70000001
    PT_SHT_ARM_PREEMPTMAP = 0x70000002
    PT_SHT_ARM_ATTRIBUTES = 0x70000003
    PT_SHT_ARM_DEBUGOVERLAY = 0x70000004
    PT_SHT_ARM_OVERLAYSECTION = 0x70000005


class p_flags:
    """ELF program-header permission flag combinations."""

    PF_None = 0x0
    PF_Exec = 0x1
    PF_Write = 0x2
    PF_Write_Exec = 0x3
    PF_Read = 0x4
    PF_Read_Exec = 0x5
    PF_Read_Write = 0x6
    PF_Read_Write_Exec = 0x7


class s_name:
    """Reserved ELF section-name index constants."""

    SHN_UNDEF = 0x0  # undefined, e.g. undefined symbol
    SHN_LORESERVE = 0xFF00  # Lower bound of reserved indices
    SHN_LOPROC = 0xFF00  # Lower bound processor-specific index
    SHN_BEFORE = 0xFF00  # Order section before all others (Solaris)
    SHN_AFTER = 0xFF01  # Order section after all others (Solaris)
    SHN_HIPROC = 0xFF1F  # Upper bound processor-specific index
    SHN_LOOS = 0xFF20  # Lower bound OS-specific index
    SHN_HIOS = 0xFF3F  # Upper bound OS-specific index
    SHN_ABS = 0xFFF1  # Absolute value, not relocated
    SHN_COMMON = 0xFFF2  # FORTRAN common or unallocated C
    SHN_XINDEX = 0xFFFF  # Index is in extra table
    SHN_HIRESERVE = 0xFFFF  # Upper bound of reserved indices


class s_type:
    """ELF section type constants."""

    SHT_NULL = 0x0  # Inactive section header
    SHT_PROGBITS = 0x1  # Information defined by the program
    SHT_SYMTAB = 0x2  # Symbol table - not DLL
    SHT_STRTAB = 0x3  # String table
    SHT_RELA = 0x4  # Explicit addend relocations, Elf64_Rela
    SHT_HASH = 0x5  # Symbol hash table
    SHT_DYNAMIC = 0x6  # Information for dynamic linking
    SHT_NOTE = 0x7  # A Note section
    SHT_NOBITS = 0x8  # Like SHT_PROGBITS with no data
    SHT_REL = 0x9  # Implicit addend relocations, Elf64_Rel
    SHT_SHLIB = 0xA  # Currently unspecified semantics
    SHT_DYNSYM = 0xD  # Symbol table for a DLL
    SHT_INIT_ARRAY = 0xE  # Array of constructors
    SHT_FINI_ARRAY = 0xF  # Array of deconstructors
    SHT_PREINIT_ARRAY = 0x10  # Array of pre-constructors
    SHT_GROUP = 0x11  # Section group
    SHT_SYMTAB_SHNDX = 0x12  # Extended section indeces
    SHT_NUM = 0x13  # Number of defined types
    SHT_LOOS = 0x60000000  # Lowest OS-specific section type
    SHT_GNU_ATTRIBUTES = 0x6FFFFFF5  # Object attribuytes
    SHT_GNU_HASH = 0x6FFFFFF6  # GNU-style hash table
    SHT_GNU_LIBLIST = 0x6FFFFFF7  # Prelink library list
    SHT_CHECKSUM = 0x6FFFFFF8  # Checksum for DSO content
    SHT_LOSUNW = 0x6FFFFFFA  # Sun-specific low bound
    SHT_SUNW_move = 0x6FFFFFFA  # Same thing
    SHT_SUNW_COMDAT = 0x6FFFFFFB
    SHT_SUNW_syminfo = 0x6FFFFFFC
    SHT_GNU_verdef = 0x6FFFFFFD  # Version definition section
    SHT_GNU_verdneed = 0x6FFFFFFE  # Version needs section
    SHT_GNY_versym = 0x6FFFFFFF  # Version symbol table
    SHT_HISUNW = 0x6FFFFFFF  # Sun-specific high bound
    SHT_HIOS = 0x6FFFFFFF  # Highest OS-specific section type
    SHT_LOPROC = 0x70000000  # Start of processor-specific section type
    SHT_HIPROC = 0x7FFFFFFF  # End of processor-specific section type
    SHT_LOUSER = 0x80000000  # Start of application-specific
    SHT_HIUSER = 0x8FFFFFFF  # End of application-specific


class s_flags:
    """ELF section flag combinations."""

    SF_None = 0x0
    SF_Exec = 0x1
    SF_Alloc = 0x2
    SF_Alloc_Exec = 0x3
    SF_Write = 0x4
    SF_Write_Exec = 0x5
    SF_Write_Alloc = 0x6
    SF_Write_Alloc_Exec = 0x7


class structhelper_io:
    """Small binary reader wrapper used by the local ELF parser."""

    pos = 0

    def __init__(self, data: BytesIO = None, direction="little"):
        """Create the binary reader.

        Usage:
            structhelper_io(data=None, direction="little")
        """
        self.data = data
        self.direction = direction

    def setdata(self, data, offset=0):
        """Replace the input stream and seek to an optional offset.

        Usage:
            setdata(data, offset=0)
        """
        self.pos = offset
        self.data = data

    def qword(self, direction=None):
        """Read one 64-bit integer.

        Usage:
            qword(direction=None)
        """
        if direction is None:
            direction = self.direction
        dat = int.from_bytes(self.data.read(8), direction)
        return dat

    def dword(self, direction=None):
        """Read one 32-bit integer.

        Usage:
            dword(direction=None)
        """
        if direction is None:
            direction = self.direction
        dat = int.from_bytes(self.data.read(4), direction)
        return dat

    def dwords(self, dwords=1, direction=None):
        """Read multiple 32-bit integers.

        Usage:
            dwords(dwords=1, direction=None)
        """
        if direction is None:
            direction = self.direction
        dat = [int.from_bytes(self.data.read(4), direction) for _ in range(dwords)]
        return dat

    def short(self, direction=None):
        """Read one 16-bit integer.

        Usage:
            short(direction=None)
        """
        if direction is None:
            direction = self.direction
        dat = int.from_bytes(self.data.read(2), direction)
        return dat

    def shorts(self, shorts, direction=None):
        """Read multiple 16-bit integers.

        Usage:
            shorts(shorts, direction=None)
        """
        if direction is None:
            direction = self.direction
        dat = [int.from_bytes(self.data.read(2), direction) for _ in range(shorts)]
        return dat

    def bytes(self, rlen=1):
        """Read raw bytes, collapsing one-byte reads to an integer.

        Usage:
            bytes(rlen=1)
        """
        dat = self.data.read(rlen)
        if dat == b"":
            return dat
        if rlen == 1:
            return dat[0]
        return dat

    def string(self, rlen=1):
        """Read a raw byte string without decoding it.

        Usage:
            string(rlen=1)
        """
        dat = self.data.read(rlen)
        return dat

    def getpos(self):
        """Return the current stream position.

        Usage:
            getpos()
        """
        return self.data.tell()

    def seek(self, pos):
        """Seek the wrapped stream to an absolute position.

        Usage:
            seek(pos)
        """
        self.data.seek(pos)


class elf(Logger):
    """Lightweight ELF parser used for segment mapping and address translation."""

    class memorysegment:
        """Mapped memory segment summary extracted from one program header."""

        phy_addr = 0
        virt_start_addr = 0
        virt_end_addr = 0
        file_start_addr = 0
        file_end_addr = 0
        p_type = 0
        p_flags = 0
        p_align = 0

        def __repr__(self):
            """Render one mapped segment in a compact human-readable form.

            Usage:
                repr(memorysegment)
            """
            return (
                f"Phy_addr: {hex(self.phy_addr)} virt_start_addr: {hex(self.virt_start_addr)} virt_end_addr: {hex(self.virt_end_addr)} file_start_addr: {hex(self.file_end_addr)} file_start_addr: {hex(self.file_end_addr)} "
                + f"p_type: {hex(self.p_type)} p_flags: {hex(self.p_flags)} p_align: {hex(self.p_align)}"
            )

    class ElfHeader:
        """Parsed ELF header fields from the file identification block and header."""

        def __init__(self, indata):
            """Parse the ELF header from raw file bytes.

            Usage:
                ElfHeader(indata)
            """
            rf = structhelper_io(BytesIO(indata))
            self.magic = rf.bytes(4)
            if self.magic == b"\x7fELF":
                self.ei_class_2 = rf.bytes()
                self.ei_data = rf.bytes()
                self.ei_version = rf.bytes()
                self.ei_osabi = rf.bytes()
                self.ei_abiversion = rf.bytes()
                self.ei_pad = rf.bytes(6)
                self.ei_nident_size = rf.bytes()
                if self.ei_class_2 == 1:
                    # 32Bit
                    self.e_type = rf.short()
                    self.e_machine = rf.short()
                    self.e_version = rf.dword()
                    self.e_entry_START_ADDRESS = rf.dword()
                    self.e_phoff_PROGRAM_HEADER_OFFSET_IN_FILE = rf.dword()
                    self.e_shoff_SECTION_HEADER_OFFSET_IN_FILE = rf.dword()
                    self.e_flags = rf.dword()
                    self.e_ehsize_ELF_HEADER_SIZE = rf.short()
                    self.e_phentsize_PROGRAM_HEADER_ENTRY_SIZE_IN_FILE = rf.short()
                    self.e_phnum_NUMBER_OF_PROGRAM_HEADER_ENTRIES = rf.short()
                    self.e_shentsize_SECTION_HEADER_ENTRY_SIZE = rf.short()
                    self.e_shnum_NUMBER_OF_SECTION_HEADER_ENTRIES = rf.short()
                    self.e_shtrndx_STRING_TABLE_INDEX = rf.short()
                elif self.ei_class_2 == 2:
                    self.e_type = rf.short()
                    self.e_machine = rf.short()
                    self.e_version = rf.dword()
                    self.e_entry_START_ADDRESS = rf.qword()
                    self.e_phoff_PROGRAM_HEADER_OFFSET_IN_FILE = rf.qword()
                    self.e_shoff_SECTION_HEADER_OFFSET_IN_FILE = rf.qword()
                    self.e_flags = rf.dword()
                    self.e_ehsize_ELF_HEADER_SIZE = rf.short()
                    self.e_phentsize_PROGRAM_HEADER_ENTRY_SIZE_IN_FILE = rf.short()
                    self.e_phnum_NUMBER_OF_PROGRAM_HEADER_ENTRIES = rf.short()
                    self.e_shentsize_SECTION_HEADER_ENTRY_SIZE = rf.short()
                    self.e_shnum_NUMBER_OF_SECTION_HEADER_ENTRIES = rf.short()
                    self.e_shtrndx_STRING_TABLE_INDEX = rf.short()

    def __init__(self, indata, filename, logger, emu):
        """Parse an ELF image and derive its memory layout.

        Usage:
            elf(indata, filename, logger, emu)
        """
        super().__init__(logger, emu)
        self.elfclass = None
        self.data = indata
        self.filename = filename
        self.header, self.pentry, self.sentry = self.parse()
        if self.header is not None:
            self.memorylayout = []
            for entry in self.pentry:
                ms = self.memorysegment()
                ms.phy_addr = entry.phy_addr
                ms.virt_start_addr = entry.virt_addr
                ms.virt_end_addr = entry.virt_addr + entry.seg_mem_len
                ms.file_start_addr = entry.from_file
                ms.file_end_addr = entry.from_file + entry.seg_file_len
                ms.p_type = entry.p_type
                ms.p_flags = entry.p_flags
                ms.p_align = entry.p_align
                self.memorylayout.append(ms)

    def getfileoffset(self, offset):
        """Translate a virtual address into a file offset.

        Usage:
            getfileoffset(offset)
        """
        for memsegment in self.memorylayout:
            if memsegment.virt_end_addr >= offset >= memsegment.virt_start_addr:
                return offset - memsegment.virt_start_addr + memsegment.file_start_addr
        return None

    def getvirtaddr(self, fileoffset):
        """Translate a file offset into a virtual address.

        Usage:
            getvirtaddr(fileoffset)
        """
        for memsegment in self.memorylayout:
            if memsegment.file_end_addr >= fileoffset >= memsegment.file_start_addr:
                return (
                    memsegment.virt_start_addr + fileoffset - memsegment.file_start_addr
                )
        return None

    def getbaseaddr(self, offset):
        """Return the base virtual address of the segment containing `offset`.

        Usage:
            getbaseaddr(offset)
        """
        for memsegment in self.memorylayout:
            if memsegment.virt_end_addr >= offset >= memsegment.virt_start_addr:
                return memsegment.virt_start_addr
        return None

    class programentry:
        """One parsed program-header entry from the ELF file."""

        p_type = 0
        from_file = 0
        virt_addr = 0
        phy_addr = 0
        seg_file_len = 0
        seg_mem_len = 0
        p_flags = 0
        p_align = 0

        def program_type(self, ptype: int):
            """Return a descriptive name for one program-header type.

            Usage:
                program_type(ptype)
            """
            match ptype:
                case p_type_e.PT_NULL:
                    return "NULL"
                case p_type_e.PT_LOAD:
                    return "Loadable Segment"
                case p_type_e.PT_DYNAMIC:
                    return "Dynamic Segment"
                case p_type_e.PT_INERP:
                    return "Interpreter Path"
                case p_type_e.PT_NOTE:
                    return "Note"
                case p_type_e.PT_SHLIB:
                    return "PT_SHLIB"
                case p_type_e.PT_PHDR:
                    return "Program Header"
                case p_type_e.PT_TLS:
                    return "Thread-local Storage"
                case p_type_e.PT_NUM:
                    return "Number of defined sections"
                case p_type_e.PT_LOOS:
                    return "OS-specific start"
                case p_type_e.PT_GNU_EH_FRAME:
                    return "GCC .eh_frame_hdr Segment"
                case p_type_e.PT_GNU_STACK:
                    return "GNU Stack (executability)"
                case p_type_e.PT_GNU_RELRO:
                    return "GNU Read-only After Relocation"
                case p_type_e.PT_SHT_ARM_EXIDX:
                    return "Exception Index table"
                case p_type_e.PT_SHT_ARM_PREEMPTMAP:
                    return "BPABI DLL dynamic linking pre-emption map"
                case p_type_e.PT_SHT_ARM_ATTRIBUTES:
                    return "Object file compatibility attributes"
                case p_type_e.PT_SHT_ARM_DEBUGOVERLAY:
                    return "Debug Overlay (1)"
                case p_type_e.PT_SHT_ARM_OVERLAYSECTION:
                    return "Debug Overlay (2)"

        def program_flags(self, flags: int):
            """Return a compact permission summary for one segment flag mask.

            Usage:
                program_flags(flags)
            """
            rv = "("
            rv += "R" if flags & p_flags.PF_Read else "_"
            rv += "W" if flags & p_flags.PF_Write else "_"
            rv += "X" if flags & p_flags.PF_Exec else "_"
            rv += ")"
            return rv

        def __repr__(self):
            """Return a human-readable summary of the program-header entry.

            Usage:
                repr(programentry)
            """
            segment_type = self.program_type(self.p_type) or f"{self.p_type:#x}"
            return f"Type: {segment_type}, Flags: {self.program_flags(self.p_flags)}"

    def parse_programentry(self, dat):
        """Parse one raw program-header entry.

        Usage:
            parse_programentry(dat)
        """
        pe = self.programentry()
        if self.elfclass == 1:
            (
                pe.p_type,
                pe.from_file,
                pe.virt_addr,
                pe.phy_addr,
                pe.seg_file_len,
                pe.seg_mem_len,
                pe.p_flags,
                pe.p_align,
            ) = unpack("<IIIIIIII", dat)
        elif self.elfclass == 2:
            (
                pe.p_type,
                pe.p_flags,
                pe.from_file,
                pe.virt_addr,
                pe.phy_addr,
                pe.seg_file_len,
                pe.seg_mem_len,
                pe.p_align,
            ) = unpack("<IIQQQQQQ", dat)
        return pe

    def parse(self):
        """Parse the ELF header, program headers, and section headers.

        Usage:
            parse()
        """
        header = self.ElfHeader(self.data)
        if header.magic == b"\x7fELF":
            self.elfclass = header.ei_class_2
            if self.elfclass == 1:  # 32Bit
                start = 0x28
            elif self.elfclass == 2:  # 64Bit
                start = 0x34
            else:
                self.print("Error on parsing " + self.filename)
                return ["", ""]
            elfheadersize, programheaderentrysize, programheaderentrycount = unpack(
                "<HHH", self.data[start : start + 3 * 2]
            )
            programheadersize = programheaderentrysize * programheaderentrycount
            # header = self.data[0:elfheadersize + programheadersize]
            pentry = []
            for i in range(0, programheaderentrycount):
                start = elfheadersize + (i * programheaderentrysize)
                end = start + programheaderentrysize
                pentry.append(self.parse_programentry(self.data[start:end]))

            rf = structhelper_io(
                BytesIO(
                    self.data[
                        header.e_shoff_SECTION_HEADER_OFFSET_IN_FILE : header.e_shoff_SECTION_HEADER_OFFSET_IN_FILE
                        + header.e_shnum_NUMBER_OF_SECTION_HEADER_ENTRIES
                        * header.e_shentsize_SECTION_HEADER_ENTRY_SIZE
                    ]
                )
            )
            sentry = []
            for i in range(header.e_shnum_NUMBER_OF_SECTION_HEADER_ENTRIES):
                if self.elfclass == 1:

                    class section_table_entry:
                        s_name = rf.dword()
                        s_type = rf.dword()
                        s_flags = rf.dword()
                        s_addr = rf.dword()
                        s_offset = rf.dword()
                        s_size = rf.dword()
                        s_link = rf.dword()
                        s_info = rf.dword()
                        s_addralign = rf.dword()
                        s_entsize = rf.dword()
                        if s_name != 0:
                            section_name_off = (
                                header.e_shoff_SECTION_HEADER_OFFSET_IN_FILE
                                + (
                                    header.e_shentsize_SECTION_HEADER_ENTRY_SIZE
                                    * header.e_shtrndx_STRING_TABLE_INDEX
                                )
                            )
                            section_name_block_off = section_name_off + 2 * 4 + 4 + 4
                            section_name_block_off = int.from_bytes(
                                self.data[
                                    section_name_block_off : section_name_block_off + 4
                                ],
                                "little",
                            )
                            s_name = self.data[
                                s_name
                                + section_name_block_off : s_name
                                + section_name_block_off
                                + 255
                            ]
                            s_name = s_name[: s_name.find(b"\x00")]

                    st = section_table_entry()
                    sentry.append(st)
                elif self.elfclass == 2:

                    class section_table_entry:
                        s_name = rf.qword()
                        s_type = rf.qword()
                        s_flags = rf.qword()
                        s_addr = rf.qword()
                        s_offset = rf.qword()
                        s_size = rf.qword()
                        s_link = rf.qword()
                        s_info = rf.qword()
                        s_addralign = rf.qword()
                        s_entsize = rf.qword()
                        if s_name != 0:
                            section_name_off = (
                                header.e_shoff_SECTION_HEADER_OFFSET_IN_FILE
                                + (
                                    header.e_shentsize_SECTION_HEADER_ENTRY_SIZE
                                    * header.e_shtrndx_STRING_TABLE_INDEX
                                )
                            )
                            section_name_block_off = section_name_off + 2 * 4 + 8 + 8
                            section_name_block_off = int.from_bytes(
                                self.data[
                                    section_name_block_off : section_name_block_off + 8
                                ],
                                "little",
                            )
                            s_name = self.data[
                                s_name
                                + section_name_block_off : s_name
                                + section_name_block_off
                                + 255
                            ]
                            s_name = s_name[: s_name.find(b"\x00")].decode(
                                "utf-8", errors="replace"
                            )

                    st = section_table_entry()
                    sentry.append(st)
            return [header, pentry, sentry]
        return [None, None, None]
