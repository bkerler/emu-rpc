import inspect
import sys
import traceback
from binascii import hexlify
from pathlib import Path
from struct import unpack
import logging
import os
import sys
from queue import Queue
import usb.core  # pyusb
import usb.util
import time
import inspect
import traceback
import array
import usb.backend.libusb0
import usb.backend.libusb1
from struct import pack, calcsize
from enum import Enum
from binascii import hexlify
from ctypes import c_void_p, c_int

from Cryptodome.Cipher import AES
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from Library.memory import memrange

from emulator import *
from unicorn.arm_const import *
import hashlib
import logging

default_ids = [
    [0x0E8D, 0x0003, -1],  # MTK Brom
    [0x0E8D, 0x6000, 2],  # MTK Preloader
    [0x0E8D, 0x2000, -1],  # MTK Preloader
    [0x0E8D, 0x2001, -1],  # MTK Preloader
    [0x0E8D, 0x20FF, -1],  # MTK Preloader
    [0x0E8D, 0x3000, -1],  # MTK Preloader
    [0x1004, 0x6000, 2],  # LG Preloader
    [0x22D9, 0x0006, -1],  # OPPO Preloader
    [0x0FCE, 0xF200, -1],  # Sony Brom
    [0x0FCE, 0xD1E9, -1],  # Sony Brom XA1
    [0x0FCE, 0xD1E2, -1],  # Sony Brom
    [0x0FCE, 0xD1EC, -1],  # Sony Brom L1
    [0x0FCE, 0xD1DD, -1],  # Sony F3111
]


class DeviceClass:

    def __init__(self, loglevel=logging.INFO, portconfig=None, devclass=-1):
        self.connected = False
        self.timeout = 1000
        self.maxsize = 512
        self.vid = None
        self.pid = None
        self.stopbits = None
        self.databits = None
        self.parity = None
        self.baudrate = None
        self.configuration = None
        self.device = None
        self.devclass = devclass
        self.loglevel = loglevel
        self.xmlread = True
        self.portconfig = portconfig
        self.portname = None
        self.info = print
        self.error = print
        self.warning = print
        self.debug = print

    def get_read_packetsize(self):
        raise NotImplementedError()

    def get_write_packetsize(self):
        raise NotImplementedError()

    def connect(self, ep_in=-1, ep_out=-1):
        raise NotImplementedError()

    def setportname(self, portname: str):
        raise NotImplementedError()

    def set_fast_mode(self, enabled: bool):
        raise NotImplementedError

    def close(self, reset=False):
        raise NotImplementedError()

    def flush(self):
        raise NotImplementedError()

    def detectdevices(self):
        raise NotImplementedError()

    def get_interface_count(self):
        raise NotImplementedError()

    def set_line_coding(self, baudrate=None, parity=0, databits=8, stopbits=1):
        raise NotImplementedError()

    def setbreak(self):
        raise NotImplementedError()

    def setcontrollinestate(self, rts=None, dtr=None, is_ftdi=False):
        raise NotImplementedError()

    def write(self, command, pktsize=None):
        raise NotImplementedError()

    def usbwrite(self, data, pktsize=None):
        raise NotImplementedError()

    def usbread(self, resplen=None, timeout=0, w_max_packet_size=None):
        raise NotImplementedError()

    def usbxmlread(self, maxtimeout=100):
        raise NotImplementedError()

    def ctrl_transfer(
        self, bm_request_type, b_request, w_value, w_index, data_or_w_length
    ):
        raise NotImplementedError()

    def usbreadwrite(self, data, resplen):
        raise NotImplementedError()

    def read(self, length=None, timeout=-1):
        if timeout == -1:
            timeout = self.timeout
        if length is None:
            length = self.maxsize
        return self.usbread(length, timeout)

    def rdword(self, count=1, little=False):
        rev = "<" if little else ">"
        value = self.usbread(4 * count)
        data = unpack(rev + "I" * count, value)
        if count == 1:
            return data[0]
        return data

    def rword(self, count=1, little=False):
        rev = "<" if little else ">"
        data = []
        for _ in range(count):
            v = self.usbread(2)
            if len(v) == 0:
                return data
            data.append(unpack(rev + "H", v)[0])
        if count == 1:
            return data[0]
        return data

    def rbyte(self, count=1):
        return self.usbread(count)

    def verify_data(self, data, pre="RX:"):
        if isinstance(data, bytes) or isinstance(data, bytearray):
            if data[:5] == b"<?xml":
                try:
                    rdata = b""
                    for line in data.split(b"\n"):
                        try:
                            self.debug(pre + line.decode("utf-8"))
                            rdata += line + b"\n"
                        except Exception:
                            v = hexlify(line)
                            self.debug(pre + v.decode("utf-8"))
                    return rdata
                except Exception as err:
                    self.debug(str(err))
                    pass
        return data


USB_DIR_OUT = 0  # to device
USB_DIR_IN = 0x80  # to host

# USB types, the second of three bRequestType fields
USB_TYPE_MASK = 0x03 << 5
USB_TYPE_STANDARD = 0x00 << 5
USB_TYPE_CLASS = 0x01 << 5
USB_TYPE_VENDOR = 0x02 << 5
USB_TYPE_RESERVED = 0x03 << 5

# USB recipients, the third of three bRequestType fields
USB_RECIP_MASK = 0x1F
USB_RECIP_DEVICE = 0x00
USB_RECIP_INTERFACE = 0x01
USB_RECIP_ENDPOINT = 0x02
USB_RECIP_OTHER = 0x03
# From Wireless USB 1.0
USB_RECIP_PORT = 0x04
USB_RECIP_RPIPE = 0x05

tag = 0


class CdcCmds:
    SEND_ENCAPSULATED_COMMAND = 0x00
    GET_ENCAPSULATED_RESPONSE = 0x01
    SET_COMM_FEATURE = 0x02
    GET_COMM_FEATURE = 0x03
    CLEAR_COMM_FEATURE = 0x04
    SET_AUX_LINE_STATE = 0x10
    SET_HOOK_STATE = 0x11
    PULSE_SETUP = 0x12
    SEND_PULSE = 0x13
    SEND_PULSE_TIME = 0x14
    RING_AUX_JACK = 0x15
    SET_LINE_CODING = 0x20
    GET_LINE_CODING = 0x21
    SET_CONTROL_LINE_STATE = 0x22
    SEND_BREAK = 0x23  # wValue is break time
    SET_RINGER_PARMS = 0x30
    GET_RINGER_PARMS = 0x31
    SET_OPERATION_PARMS = 0x32
    GET_OPERATION_PARMS = 0x33
    SET_LINE_PARMS = 0x34
    GET_LINE_PARMS = 0x35
    DIAL_DIGITS = 0x36
    SET_UNIT_PARAMETER = 0x37
    GET_UNIT_PARAMETER = 0x38
    CLEAR_UNIT_PARAMETER = 0x39
    GET_PROFILE = 0x3A
    SET_ETHERNET_MULTICAST_FILTERS = 0x40
    SET_ETHERNET_POWER_MANAGEMENT_PATTERN_FILTER = 0x41
    GET_ETHERNET_POWER_MANAGEMENT_PATTERN_FILTER = 0x42
    SET_ETHERNET_PACKET_FILTER = 0x43
    GET_ETHERNET_STATISTIC = 0x44
    SET_ATM_DATA_FORMAT = 0x50
    GET_ATM_DEVICE_STATISTICS = 0x51
    SET_ATM_DEFAULT_VC = 0x52
    GET_ATM_VC_STATISTICS = 0x53
    GET_NTB_PARAMETERS = 0x80
    GET_NET_ADDRESS = 0x81
    SET_NET_ADDRESS = 0x82
    GET_NTB_FORMAT = 0x83
    SET_NTB_FORMAT = 0x84
    GET_NTB_INPUT_SIZE = 0x85
    SET_NTB_INPUT_SIZE = 0x86
    GET_MAX_DATAGRAM_SIZE = 0x87
    SET_MAX_DATAGRAM_SIZE = 0x88
    GET_CRC_MODE = 0x89
    SET_CRC_MODE = 0x8A


class UsbClass(DeviceClass):

    @staticmethod
    def load_windows_dll():
        if os.name == "nt":
            try:
                # add pygame folder to Windows DLL search paths
                windows_dir = os.path.join(
                    os.path.abspath(os.path.dirname(__file__)), "..", "..", "Windows"
                )
                try:
                    os.add_dll_directory(windows_dir)
                except Exception:
                    pass
                os.environ["PATH"] = windows_dir + ";" + os.environ["PATH"]
            except Exception:
                pass
            del windows_dir

    def __init__(self, loglevel=logging.INFO, portconfig=None, devclass=-1):
        super().__init__(loglevel, portconfig, devclass)
        self.load_windows_dll()
        self.connected = False
        self.timeout = 1000
        self.buffer = array.array("B", [0]) * 1048576
        self.vid = None
        self.pid = None
        self.fast = False
        self.stopbits = None
        self.databits = None
        self.interface = None
        self.parity = None
        self.baudrate = None
        self.EP_IN = None
        self.EP_OUT = None
        self.is_serial = False
        self.queue = Queue()
        if (
            sys.platform.startswith("freebsd")
            or sys.platform.startswith("linux")
            or sys.platform.startswith("darwin")
        ):
            self.backend = usb.backend.libusb1.get_backend(
                find_library=lambda x: "libusb-1.0.so"
            )
        elif sys.platform.startswith("win32"):
            if calcsize("P") * 8 == 64:
                self.backend = usb.backend.libusb1.get_backend(
                    find_library=lambda x: "libusb-1.0.dll"
                )
            else:
                self.backend = usb.backend.libusb1.get_backend(
                    find_library=lambda x: "libusb32-1.0.dll"
                )
        if self.backend is not None:
            try:
                self.backend.lib.libusb_set_option.argtypes = [c_void_p, c_int]
                self.backend.lib.libusb_set_option(self.backend.ctx, 1)
            except Exception:
                self.backend = None

    def set_fast_mode(self, enabled):
        self.fast = bool(enabled)

    def verify_data(self, data, pre="RX:"):
        if isinstance(data, bytes) or isinstance(data, bytearray):
            if data[:5] == b"<?xml":
                try:
                    rdata = b""
                    for line in data.split(b"\n"):
                        try:
                            self.debug(pre + line.decode("utf-8"))
                            rdata += line + b"\n"
                        except Exception:
                            v = hexlify(line)
                            self.debug(pre + v.decode("utf-8"))
                    return rdata
                except Exception as err:
                    self.debug(str(err))
                    pass
        return data

    def get_interface_count(self):
        if self.vid is not None:
            self.device = usb.core.find(
                idVendor=self.vid, idProduct=self.pid, backend=self.backend
            )
            if self.device is None:
                self.debug("Couldn't detect the device. Is it connected ?")
                return False
            try:
                self.device.set_configuration()
            except Exception as err:
                self.debug(str(err))
                pass
            self.configuration = self.device.get_active_configuration()
            self.debug(2, self.configuration)
            return self.configuration.bNumInterfaces
        else:
            print("No device detected. Is it connected ?")
        return 0

    def flush(self):
        return

    def connect(self, ep_in=-1, ep_out=-1):
        if self.connected:
            self.close()
            self.connected = False
        self.device = None
        self.EP_OUT = None
        self.EP_IN = None
        devclass = 0x2
        devices = usb.core.find(
            find_all=True, bDeviceClass=devclass, backend=self.backend
        )
        for dev in devices:
            for usbid in self.portconfig:
                if dev.idProduct == usbid[1] and dev.idVendor == usbid[0]:
                    self.device = dev
                    self.vid = dev.idVendor
                    self.pid = dev.idProduct
                    self.interface = usbid[2]
                    break
            if self.device is not None:
                break

        if self.device is None:
            self.debug("Couldn't detect the device. Is it connected ?")
            return False

        try:
            self.configuration = self.device.get_active_configuration()
        except usb.core.USBError as e:
            if e.strerror == "Configuration not set":
                self.device.set_configuration()
                self.configuration = self.device.get_active_configuration()
            if e.errno == 13:
                self.backend = usb.backend.libusb0.get_backend()
                self.device = usb.core.find(
                    idVendor=self.vid, idProduct=self.pid, backend=self.backend
                )
        if self.configuration is None:
            self.error("Couldn't get device configuration.")
            return False
        if self.interface == -1:
            for interfacenum in range(0, self.configuration.bNumInterfaces):
                itf = usb.util.find_descriptor(
                    self.configuration, bInterfaceNumber=interfacenum
                )
                if self.devclass != -1:
                    if itf.bInterfaceClass == self.devclass:  # MassStorage
                        self.interface = interfacenum
                        break
                else:
                    self.interface = interfacenum
                    break

        self.debug(self.configuration)
        if self.interface > self.configuration.bNumInterfaces:
            print(
                "Invalid interface, max number is %d"
                % self.configuration.bNumInterfaces
            )
            return False

        if self.interface != -1:
            itf = usb.util.find_descriptor(
                self.configuration, bInterfaceNumber=self.interface
            )
            try:
                if self.device.is_kernel_driver_active(0):
                    self.debug("Detaching kernel driver")
                    self.device.detach_kernel_driver(0)
            except Exception as err:
                self.debug(f"No kernel driver supported: {str(err)}")
            try:
                usb.util.claim_interface(self.device, 0)
            except Exception:
                return False

            self.debug(self.configuration)
            try:
                if self.device.is_kernel_driver_active(self.interface):
                    self.debug("Detaching kernel driver")
                    self.device.detach_kernel_driver(self.interface)
            except Exception as err:
                self.debug(f"No kernel driver supported: {str(err)}")
            try:
                if self.interface != 0:
                    usb.util.claim_interface(self.device, self.interface)
            except Exception:
                return False

            self.EP_OUT = ep_out
            self.EP_IN = ep_in
            if ep_out == -1:
                self.EP_OUT = usb.util.find_descriptor(
                    itf,
                    # match the first OUT endpoint
                    custom_match=lambda xe: usb.util.endpoint_direction(
                        xe.bEndpointAddress
                    )
                    == usb.util.ENDPOINT_OUT,
                )
            if ep_in == -1:
                self.EP_IN = usb.util.find_descriptor(
                    itf,
                    # match the first OUT endpoint
                    custom_match=lambda xe: usb.util.endpoint_direction(
                        xe.bEndpointAddress
                    )
                    == usb.util.ENDPOINT_IN,
                )
            self.connected = True
            return True
        print("Couldn't find CDC interface. Aborting.")
        self.connected = False
        return False

    def close(self, reset=False):
        if self.connected:
            try:
                if reset:
                    self.device.reset()
                try:
                    if not self.device.is_kernel_driver_active(self.interface):
                        # self.device.attach_kernel_driver(self.interface) #Do NOT uncomment
                        self.device.attach_kernel_driver(0)
                except Exception:
                    pass
            except Exception as err:
                self.info(str(err))
            if reset:
                try:
                    if not self.device.is_kernel_driver_active(0):
                        # self.device.attach_kernel_driver(self.interface) #Do NOT uncomment
                        self.device.attach_kernel_driver(0)
                except Exception:
                    pass
            pass
            usb.util.dispose_resources(self.device)
            del self.device
            if reset:
                time.sleep(2)
            self.connected = False

    def write(self, command, pktsize=None):
        if pktsize is None:
            pktsize = self.EP_OUT.wMaxPacketSize
        if isinstance(command, str):
            command = bytes(command, "utf-8")
        pos = 0
        if command != b"":
            i = 0
            while pos < len(command):
                try:
                    ctr = self.EP_OUT.write(command[pos : pos + pktsize])
                    if ctr <= 0:
                        self.info(ctr)
                    else:
                        pos += ctr
                except Exception as err:
                    self.debug(str(err))
                    # print("Error while writing")
                    # time.sleep(0.01)
                    i += 1
                    if i == 3:
                        return False
                    pass
        else:
            try:
                self.EP_OUT.write(b"")
            except usb.core.USBError as err:
                error = str(err.strerror)
                if "timeout" in error:
                    # time.sleep(0.01)
                    try:
                        self.EP_OUT.write(b"")
                    except Exception as err:
                        self.debug(str(err))
                        return False
                return True
        self.verify_data(bytearray(command), "TX:")
        return True

    def get_read_packetsize(self):
        return self.EP_IN.wMaxPacketSize

    def get_write_packetsize(self):
        return self.EP_OUT.wMaxPacketSize

    def usbread(self, resplen=None, maxtimeout=100, w_max_packet_size=None):
        if resplen is None:
            resplen = self.maxsize
        if resplen <= 0:
            self.info("Warning !")
        res = bytearray()
        timeout = 0
        loglevel = self.loglevel
        epr = self.EP_IN.read
        q = self.queue
        b = self.buffer
        if w_max_packet_size is None:
            w_max_packet_size = self.EP_IN.wMaxPacketSize
        extend = res.extend
        fast = self.fast
        buffer = None
        buflen = min(resplen, w_max_packet_size)
        if self.fast:
            buffer = b[:buflen]
        bytestoread = resplen
        while bytestoread > 0:
            bytestoread = resplen - len(res) if len(res) < resplen else 0
            if not q.empty():
                extend(q.get(bytestoread))
            if bytestoread <= 0:
                break
            sz = min(buflen, bytestoread)
            try:
                if fast:
                    rlen = epr(buffer, timeout)
                    if rlen > sz:
                        self.warning("Buffer overflow")
                        q.put(buffer[rlen:])
                        if self.loglevel == logging.DEBUG:
                            self.warning(traceback.format_exc())
                            self.warning(f"{rlen} vs {sz}")
                            self.warning(buffer[sz:].hex())
                            sys.stdout.flush()
                    extend(buffer[:rlen])
                else:
                    extend(epr(sz))
            except usb.core.USBError as e:
                error = str(e.strerror)
                if "timed out" in error:
                    self.debug("Timed out")
                    if timeout == maxtimeout:
                        return b""
                    timeout += 1
                    pass
                elif "Overflow" in error:
                    self.error("USB Overflow")
                    return b""
                elif "No such device" in error:
                    self.error("Device disconnected")
                    sys.exit(1)
                else:
                    self.info(repr(e))
                    return b""

        if loglevel == logging.DEBUG:
            self.debug(
                inspect.currentframe().f_back.f_code.co_name + ":" + hex(resplen)
            )
            if self.loglevel == logging.DEBUG:
                self.verify_data(res[:resplen], "RX:")
        return res[:resplen]

    def ctrl_transfer(
        self, bm_request_type, b_request, w_value, w_index, data_or_w_length
    ):
        ret = self.device.ctrl_transfer(
            bm_request_type=bm_request_type,
            b_request=b_request,
            w_value=w_value,
            w_index=w_index,
            data_or_w_length=data_or_w_length,
        )
        return ret[0] | (ret[1] << 8)

    class DeviceClass:
        vid = 0
        pid = 0

        def __init__(self, vid, pid):
            self.vid = vid
            self.pid = pid

    def detectdevices(self):
        dev = usb.core.find(find_all=True, backend=self.backend)
        ids = [self.DeviceClass(cfg.idVendor, cfg.idProduct) for cfg in dev]
        return ids

    def usbwrite(self, data, pktsize=None):
        if pktsize is None:
            pktsize = len(data)
        res = self.write(data, pktsize)
        # port->flush()
        return res

    def usbreadwrite(self, data, resplen):
        self.usbwrite(data)  # size
        # port->flush()
        res = self.usbread(resplen)
        return res


class Stage2:
    def __init__(self, loglevel=logging.INFO):
        self.hwcrypto = None
        self.config = None
        self.loglevel = loglevel
        self.info = print
        self.error = print
        self.warning = print
        self.emmc_inited = False
        self.cdc = UsbClass(portconfig=default_ids, loglevel=loglevel, devclass=10)
        self.usbread = self.cdc.usbread
        self.usbwrite = self.cdc.usbwrite

    def preinit(self):
        try:
            hwcode = self.read32(0x8000000)
        except Exception as err:
            print(f"Error reading hwcode...aborting: {err}")
            return False
        return True

    def read32(self, addr, dwords=1):
        result = []
        for pos in range(dwords):
            self.usbwrite(pack(">I", 0xF00DD00D))
            self.usbwrite(pack(">I", 0x4002))
            self.usbwrite(pack(">I", addr + (pos * 4)))
            self.usbwrite(pack(">I", 4))
            result.append(unpack("<I", self.usbread(4))[0])
        if len(result) == 1:
            return result[0]
        return result

    def write32(self, addr, dwords) -> bool:
        if isinstance(dwords, int):
            dwords = [dwords]
        for pos in range(0, len(dwords)):
            self.usbwrite(pack(">I", 0xF00DD00D))
            self.usbwrite(pack(">I", 0x4000))
            self.usbwrite(pack(">I", addr + (pos * 4)))
            self.usbwrite(pack(">I", 4))
            self.usbwrite(pack("<I", dwords[pos]))
            if self.usbread(4) == b"\xd0\xd0\xd0\xd0":
                continue
            else:
                return False
        return True

    def connect(self):
        self.cdc.connected = self.cdc.connect()
        return self.cdc.connected

    def close(self):
        if self.cdc.connected:
            self.cdc.close()


st2 = Stage2()
if st2.connect():
    res = st2.preinit()

a = Emu(arch="arm", mode="thumb", stack=0x200000, options={"vfp": True}, coloring=True)
a.set_filename(
    filename="/home/bjk/Projects/mtkclient_le_github/src/da_x/build/da_x.elf",
    base=0x68000000,
    offset=0,
)
a.setData(0x100000, b"\x00" * 0x100000)
a.setData(0x400000, b"\x00" * 0x40000)
a.setData(0x800000, b"\x00" * 0x40000)
a.setData(0x10017008, b"\x00\x00\x00\x00")
a.setData(0x1000A000, b"\x00" * 0x100)
a.setTrace(
    TraceOptions.TRACE_CODE
    | TraceOptions.TRACE_DATA_WRITE
    | TraceOptions.TRACE_DATA_READ
)
filename = "/home/bjk/Projects/mtkclient_le_github/src/da_x/build/da_x.elf"

encrypt = False
unlock = False
otp = b"\x00" * 32
enxor = False
swcrypt = True
cryptmode = 2
val = (
    ((enxor & 0xFF) << 24)
    | ((encrypt & 0xFF) << 16)
    | ((swcrypt & 0xFF) << 8)
    | cryptmode & 0xFF
)
flags = int.to_bytes(val, 4, "little")
seed = b"12abcdef"
#
# imei
if unlock:
    imei = bytes.fromhex(
        "BA0855B814E591D07456BD401108368ADBF2A12E64B5A7E887C07217A39A7B23"
    )
    in_data = [flags, otp, seed[:8], int.to_bytes(len(imei), 4, "little"), imei]
else:
    imei = bytes.fromhex(
        "A9 E9 DC 38 BF 6B BD 12 CC 2E F9 E6 F5 65 E8 C6 88 F7 14 11 80 2E 4D 91 8C 2B 48 A5 BB 03 C3 E5"
    )
    aeskey = bytes.fromhex(
        "0102030405060708090A0B0C0D0E0F1011120B1415161718191A1B1C00000000"
    )
    in_data = [flags, otp, seed[:8], aeskey, int.to_bytes(len(imei), 4, "little"), imei]
args_ptr = 0x100000
a.setData(args_ptr, bytes.fromhex(""))

regval = {
    "HACC_CON": 0x0000,
    "HACC_ACON": 0x0004,
    "HACC_ACON2": 0x0008,
    "HACC_ACONK": 0x000C,
    "HACC_ASRC0": 0x0010,
    "HACC_ASRC1": 0x0014,
    "HACC_ASRC2": 0x0018,
    "HACC_ASRC3": 0x001C,
    "HACC_AKEY0": 0x0020,
    "HACC_AKEY1": 0x0024,
    "HACC_AKEY2": 0x0028,
    "HACC_AKEY3": 0x002C,
    "HACC_AKEY4": 0x0030,
    "HACC_AKEY5": 0x0034,
    "HACC_AKEY6": 0x0038,
    "HACC_AKEY7": 0x003C,
    "HACC_ACFG0": 0x0040,
    "HACC_ACFG1": 0x0044,
    "HACC_ACFG2": 0x0048,
    "HACC_ACFG3": 0x004C,
    "HACC_AOUT0": 0x0050,
    "HACC_AOUT1": 0x0054,
    "HACC_AOUT2": 0x0058,
    "HACC_AOUT3": 0x005C,
    "HACC_SW_OTP0": 0x0060,
    "HACC_SW_OTP1": 0x0064,
    "HACC_SW_OTP2": 0x0068,
    "HACC_SW_OTP3": 0x006C,
    "HACC_SW_OTP4": 0x0070,
    "HACC_SW_OTP5": 0x0074,
    "HACC_SW_OTP6": 0x0078,
    "HACC_SW_OTP7": 0x007C,
    "HACC_SECINIT0": 0x0080,
    "HACC_SECINIT1": 0x0084,
    "HACC_SECINIT2": 0x0088,
    "HACC_MKJ": 0x00A0,
    "HACC_UNK": 0x00BC,
}


def handle_regs(uc, access, address, size, value, pc):
    global st2
    regs = hex(address)
    regname = ""
    if address & 0x1000A000 == 0x1000A000:
        for reg in regval:
            if regval[reg] == address & 0xFFF:
                regname = reg
                regs = f"PC:{hex(pc)} -> {regname}({hex(address)})"
                break
    if access == UC_MEM_WRITE:
        print(f"{regs} W {hex(value)}")
        st2.write32(address, value)
        sys.stdout.flush()
    elif access == UC_MEM_READ:
        # if regname=="HACC_ACON2":
        #    uc.mem_write(address, int.to_bytes(0x80008001,4,'little'))
        value = st2.read32(address)
        uc.mem_write(address, int.to_bytes(value, 4, "little"))
        print(f"{regs} R {hex(value)}")
        sys.stdout.flush()


mr = memrange(start=0x10000000, end=0x12000000, func=handle_regs)
a.set_mem_hook(mr)

"""
a.break_n_read(address=a.symbols["crypto_meta_hw"]-1, register=UC_ARM_REG_LR, name="crypto_meta_hw")
a.break_n_read(address=a.symbols["SST_Get_NVRAM_SW_Key"]-1, register=UC_ARM_REG_LR, name="SST_Get_NVRAM_SW_Key")
a.break_n_read(address=a.symbols["AES_ECB_encrypt"]-1, register=UC_ARM_REG_R1, length=0x20, name="AES_ECB_encrypt")
a.break_n_read(address=a.symbols["AES_ECB_decrypt"]-1, register=UC_ARM_REG_R1, length=0x20, name="AES_ECB_decrypt")

a.break_n_read(address=a.symbols["nvram_get_key"]-1, register=UC_ARM_REG_LR, name="nvram_get_key")
a.break_n_read(address=a.symbols["sej_set_otp"]-1, register=UC_ARM_REG_LR, name="sej_set_otp")
a.break_n_read(address=a.symbols["SST_SSF_Init"]-1, register=UC_ARM_REG_LR, name="SST_SSF_Init")
a.break_n_read(address=a.symbols["SST_SEJ_Derive_AES_128_Key"]-1, register=UC_ARM_REG_LR, name="SST_SEJ_Derive_AES_128_Key")
a.break_n_read(address=a.symbols["HACC_V3_Run"]-1, register=UC_ARM_REG_LR, name="HACC_V3_Run")
a.break_n_read(address=a.symbols["check_timeout"]-1, register=UC_ARM_REG_LR, name="check_timeout")
a.break_n_read(address=a.symbols["HACC_V3_Terminate"]-1, register=UC_ARM_REG_LR, name="HACC_V3_Terminate")
a.break_n_read(address=a.symbols["SST_ChipRK_Init"]-1, register=UC_ARM_REG_LR, name="SST_ChipRK_Init")
a.break_n_read(address=a.symbols["sst_secure_algo_with_level"]-1, register=UC_ARM_REG_LR, name="sst_secure_algo_with_level")
a.break_n_read(address=a.symbols["AES_init_ctx_iv"]-1, register=UC_ARM_REG_R3, length=0x20, name="AES_init_ctx_iv")
a.break_n_read(address=a.symbols["AES_CBC_encrypt_buffer"]-1, register=UC_ARM_REG_R1, length=0x20, name="AES_CBC_encrypt_buffer")
a.break_n_read(address=a.symbols["memcpy"]-1, register=UC_ARM_REG_R1, length=0x20, name="memcpy")


a.break_n_read(address=a.symbols["sej_aes_hw_init_4g"]-1, register=UC_ARM_REG_LR, name="sej_aes_hw_init_4g")
a.break_n_read(address=a.symbols["sej_aes_hw_internal_4g"]-1, register=UC_ARM_REG_LR, name="sej_aes_hw_internal_4g")
a.break_n_read(address=a.symbols["sej_aes_hw_init_5g"]-1, register=UC_ARM_REG_LR, name="sej_aes_hw_init_5g")
a.break_n_read(address=a.symbols["sej_aes_hw_internal_5g"]-1, register=UC_ARM_REG_LR, name="sej_aes_hw_internal_5g")

a.break_n_read(address=a.symbols["AES_init_ctx"]-1, register=UC_ARM_REG_R1, length=0x20, name="AES_init_ctx")
"""

a.break_n_read(
    address=a.symbols["sej_aes_hw_init_5g"] - 1,
    register=UC_ARM_REG_R3,
    name="sej_aes_hw_init_5g",
)
# a.break_n_read(address=0x68001d5a,register=UC_ARM_REG_R2, name="sej_aes_hw_init_5g_past")
ptrfunc = 0x800000
a.setData(ptrfunc, int.to_bytes(ptrfunc + 0x10 + 1, 4, "little"))
a.setData(ptrfunc + 4, int.to_bytes(ptrfunc + 0x14 + 1, 4, "little"))

curarg = 0


def read_data(uc, out, args):
    global curarg
    pc = uc.reg_read(UC_ARM_REG_LR)
    r0 = args.R0  # dataptr
    r1 = args.R1  # lenptr
    r0_v = in_data[curarg]
    r1_v = len(in_data[curarg])
    uc.mem_write(r0, bytes(r0_v))
    uc.mem_write(r1, int.to_bytes(r1_v, 4, "little"))
    print(f"read_data: {r0_v.hex()}, {hex(r1_v)} <= PC: {hex(pc)}")
    curarg += 1
    return 0


a.hook(ptrfunc + 0x10, read_data, 2, False)

count = 0


def write_data(uc, out, args):
    global count
    pc = uc.reg_read(UC_ARM_REG_LR)
    r0 = args.R0  # dataptr
    r1 = args.R1  # lenptr
    r0_v = uc.mem_read(r0, r1)
    print(f"write_data: {r0_v.hex()} <= PC: {hex(pc)}")
    count += 1
    if count == 2:
        print(r0_v.hex())
        sys.stdout.flush()
        uc.emu_stop()
        sys.exit(1)
    return 0


a.hook(ptrfunc + 0x14, write_data, 2, False)


sej_hw = a.symbols["cmd_sec_cfg_hw"]
a.eFunc(address=sej_hw, retAddr=0x680006A4 + 1, args=[ptrfunc])
# a.showTrace()
a.showRegs()
# a.showData('B',0x1ffba0,4)
# a.showData('B',enc_key_ptr,0x100,"seed")
# a.showData('B',enc_seed_ptr,0x20)

# data=AES.new(mode=AES.MODE_CBC,key=bytes.fromhex("AEA836609FC19545B67D680EC58A75680222A101CE88DF1D04FAB5073100D369"),iv=bytes.fromhex("8D9D6552DA83B111303E5C6693F2675C545AB33548CBEB7541B891531235805B")[:16]).encrypt(bytes.fromhex("BE410C67394D98017256AA3C8F21BB42CE75601B8F7BC3078216362B151F7F01"))
# print(data.hex())
