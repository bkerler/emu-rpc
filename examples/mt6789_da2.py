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

a = Emu(arch="arm", mode="arm", stack=0x200000, options={"vfp": True}, coloring=True)
a.set_filename(
    filename="/home/bjk/Projects/mtk_nvram/unsorted/MT6789_da2_pnd.bin",
    base=0x40000000,
    offset=0,
)
a.setData(0x100000, b"\x00" * 0x100000)
a.setData(0x400000, b"\x00" * 0x40000)
a.setData(0x800000, b"\x00" * 0x40000)
a.setData(0x10017008, b"\x00\x00\x00\x00")
a.setData(0x1000A000, b"\x00" * 0x100)
a.setTrace(TraceOptions.TRACE_CODE)


def deriveKey_enc(data):
    deriveddata = bytearray(data)
    for i in range(len(data)):
        deriveddata[i] = data[i] ^ (i & 0xFF) ^ 0x32
    return deriveddata


def data_dec(data):
    deriveddata = bytearray(data)
    for i in range(len(data)):
        deriveddata[i] = data[i] ^ (i & 0xFF) ^ 0xDE
    return deriveddata


m_sst_type = b"\x64"  # 4g: m_sst_type=b"\x64" 5g=65
unlock = b"\x01"
# otp
val_AB = bytes.fromhex(
    "ABAAA9A8AFAEADACA3A2A1A0A7A6A5A4BBBAB9B8BFBEBDBCB3B2B1B0B7B6B5B4"
)
# keybuf
val_87 = bytes.fromhex(
    "8738963F16609935B2892D054019DBDDBED9E5409B1DA8A0AA955BAA57D3509AF968DFC66130249E5AF58E0A44D1DDCC70454713F95BA8F1D2D5F020A6D2B0DD9A1EE887159B580FCBD4F5A2D7C5D790534B5B044D22AFBA40D3A0E75677B56203806FCB36D597233D81655C548B9569E54E445C8221D329AECA6C1C886C189B8796005B48899BA2FBE229E7A5B31EE008509297F9650A37990AD04B62B9D348F87AE08B2DFE120E04479F980A7E95D7CA3CC408D696569B88C52D43DCAEC0109D02F39F3157EB13F24DD5AF0B7B6FB286A18B7E05BFAF1713045BA486C199EB254A20CDC250872E2792C19A54121C08B3BEE275A4B35461F35ED892F976436E"
)
imei = bytes.fromhex("FE6277FCFCC47CF20177A1A9A26260D9557F03A59948C121D9C3EFB847EBCBE8")
imei = bytes.fromhex("BA0855B814E591D07456BD401108368ADBF2A12E64B5A7E887C07217A39A7B23")
imei = bytes.fromhex(
    "88 56 14 4D 1A D5 61 76 D0 56 F8 64 07 F5 4A 66 D2 DE 78 C7 EF AB 95 94 EC 5B 36 C3 EA 86 CD CB"
)
# imei
imei_data = deriveKey_enc(imei)
enc_type = b"\x00"
in_data = [
    enc_type,
    m_sst_type,
    unlock,
    val_AB,
    val_87,
    int.to_bytes(len(imei_data), 4, "little"),
    imei_data,
]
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
                regs = regname + "(" + hex(address) + ")"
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

a.break_n_read(
    address=0x4006E5D8, register=UC_ARM_REG_LR, name="SST_SEJ_Derive_AES_128_Key"
)
a.break_n_read(address=0x4006E52C, register=UC_ARM_REG_LR, name="sej_run_new")
a.break_n_read(address=0x4006E6A8, register=UC_ARM_REG_LR, name="SST_ChipRK_Init")
a.break_n_read(address=0x4006E6AC, register=UC_ARM_REG_LR, name="SST_Secure_Algo")
a.break_n_read(address=0x4006E3D8, register=UC_ARM_REG_LR, name="sej_crypto")
a.break_n_read(address=0x4006E3B0, register=UC_ARM_REG_LR, name="encrypt_func")
a.break_n_read(address=0x4006E3C4, register=UC_ARM_REG_LR, name="decrypt_func")
a.break_n_read(address=0x4006EAD4, register=UC_ARM_REG_R0, name="0x4006EAD4")
a.break_n_read(address=0x4006DEF8, register=UC_ARM_REG_R2, name="sej_aes_hw_internal")
a.break_n_read(address=0x4006DE94, register=UC_ARM_REG_R2, name="sej_aes_init")
a.break_n_read(
    address=0x4006DF20, register=UC_ARM_REG_R3, name="attr_in_sej_aes_hw_internal"
)

ptrfunc = 0x800000
a.setData(ptrfunc, int.to_bytes(ptrfunc + 0x10, 4, "little"))
a.setData(ptrfunc + 4, int.to_bytes(ptrfunc + 0x14, 4, "little"))

curarg = 0


def read_data(uc, out, args):
    global curarg
    pc = uc.reg_read(UC_ARM_REG_LR)
    r0 = args[0]  # dataptr
    r1 = args[1]  # lenptr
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
    r0 = args[0]  # dataptr
    r1 = args[1]  # lenptr
    r0_v = uc.mem_read(r0, r1)
    print(f"write_data: {r0_v.hex()} <= PC: {hex(pc)}")
    count += 1
    if count == 2:
        r0_dec = data_dec(r0_v)
        print(r0_dec.hex())
        sys.stdout.flush()
        uc.emu_stop()
    return 0


a.hook(ptrfunc + 0x14, write_data, 2, False)


def memcmp(uc, out, args):
    global curarg
    pc = uc.reg_read(UC_ARM_REG_LR)
    r0 = args[0]  # dataptr1
    r1 = args[1]  # dataptr2
    r2 = args[2]  # lenptr
    data1 = uc.mem_read(r0, r2)
    data2 = uc.mem_read(r1, r2)
    print(f"memcmp: len{hex(r2)}: {data1.hex()}, {data2.hex()} <= PC: {hex(pc)}")
    curarg += 1
    if data1 == data2:
        return 0
    else:
        return 2


a.hook(0x40070428, memcmp, 4, False)

pos = 0x400000


def malloc(uc, out, args):
    r0 = args[0]
    global pos
    pc = uc.reg_read(UC_ARM_REG_LR)
    destptr = pos
    pos += r0
    uc.mem_write(destptr, r0 * b"\x00")
    print(f"malloc: L:%d => %08X, pc : {hex(pc)}" % (r0, destptr))
    return destptr


a.hook(0x40009A64, malloc, 2, False)


def free(uc, out, args):
    pc = uc.reg_read(UC_ARM_REG_LR)
    print(f"free: {hex(pc)}")


a.hook(0x40009AB8, free, 1, False)

PND_CMD100FF = 0x4006E7E8
a.eFunc(address=PND_CMD100FF, retAddr=0x4006EB94, args=[ptrfunc])
# a.showTrace()
a.showRegs()
# a.showData('B',enc_key_ptr,0x100,"seed")
# a.showData('B',enc_seed_ptr,0x20)
dec = AES.new(
    key=bytes.fromhex("3f06bd14d45fa985dd027410f0214d22"), mode=AES.MODE_ECB
).decrypt(
    bytes.fromhex(
        "76 F0 51 EE A1 4B 9F C3 C0 4A 33 9C C0 02 8E 0C 14 63 AC 3A DA 23 43 D8 27 85 85 54 A9 93 29 E6"
    )
)
print(dec.hex())
