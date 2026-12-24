"""ctypes bindings for the experiment: Wintun, the Windows Filtering Platform, services and IP Helper.

Nothing is loaded at import time, so this module imports on any system. Structures use fixed-width types
only, which keeps their x64 layout the same everywhere.

Sources: ``wintun.h`` of Wintun 0.14.1; the mingw-w64 headers fwpmu.h, fwpmtypes.h, fwptypes.h, winsvc.h,
ws2ipdef.h, iptypes.h, iphlpapi.h, tcpmib.h and sddl.h; GUIDs, struct offsets and the filter model from
wireguard-windows ``tunnel/firewall``.
"""

import ctypes
import hashlib
import socket
import struct
import uuid
from ctypes import POINTER, byref, c_char_p, c_int, c_uint8, c_uint16, c_uint32, c_uint64, c_void_p, c_wchar_p


class ApiError(OSError):
    def __init__(self, function, code):
        super().__init__("%s failed: %d (0x%08X)" % (function, code, code))
        self.function, self.code = function, code


_libraries, _functions = {}, {}


def _function(dll, name, restype, *argtypes):
    """A bound function with its prototype; ``dll`` is a system DLL name or a path."""
    key = (dll, name)
    if key not in _functions:
        if dll not in _libraries:
            _libraries[dll] = ctypes.WinDLL(dll, use_last_error=True)
        function = getattr(_libraries[dll], name)
        function.restype, function.argtypes = restype, list(argtypes)
        _functions[key] = function
    return _functions[key]


def _last_error(function):
    return ApiError(function, ctypes.get_last_error())


def _status(function, code):
    """For functions that return the error code itself."""
    if code:
        raise ApiError(function, code)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", c_uint32), ("Data2", c_uint16), ("Data3", c_uint16), ("Data4", c_uint8 * 8)]

    @classmethod
    def of(cls, text):
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


# -- Wintun (wintun.h) ----------------------------------------------------------------------------------

ERROR_HANDLE_EOF = 38
ERROR_BUFFER_OVERFLOW = 111
ERROR_NO_MORE_ITEMS = 259
WAIT_TIMEOUT = 0x102
ADAPTER_GUID = "9a1d7c52-3f0e-4b8a-9d46-6f0b2c5e7a11"  # ours, random


class Wintun:
    def __init__(self, path, log):
        self.path, self.log = path, log
        self.adapter = self.session = None
        level = ctypes.WINFUNCTYPE(None, c_int, c_uint64, c_wchar_p)
        self._logger = level(lambda severity, _stamp, message: log("wintun[%d] %s" % (severity, message)))
        self._call("WintunSetLogger", None, level)(self._logger)

    def _call(self, name, restype, *argtypes):
        return _function(self.path, name, restype, *argtypes)

    def create(self, name, capacity=0x400000):
        guid = GUID.of(ADAPTER_GUID)
        create = self._call("WintunCreateAdapter", c_void_p, c_wchar_p, c_wchar_p, POINTER(GUID))
        self.adapter = create(name, "ProxyWall", byref(guid))
        if not self.adapter:
            raise _last_error("WintunCreateAdapter")
        start = self._call("WintunStartSession", c_void_p, c_void_p, c_uint32)
        self.session = start(self.adapter, capacity)  # ring size: a power of two, 128 KiB to 64 MiB
        if not self.session:
            raise _last_error("WintunStartSession")
        self.event = self._call("WintunGetReadWaitEvent", c_void_p, c_void_p)(self.session)
        self._receive = self._call("WintunReceivePacket", c_void_p, c_void_p, POINTER(c_uint32))
        self._release = self._call("WintunReleaseReceivePacket", None, c_void_p, c_void_p)
        self._allocate = self._call("WintunAllocateSendPacket", c_void_p, c_void_p, c_uint32)
        self._send = self._call("WintunSendPacket", None, c_void_p, c_void_p)
        version = self._call("WintunGetRunningDriverVersion", c_uint32)()
        self.log("wintun adapter created, driver version 0x%08X" % version)

    @property
    def luid(self):
        value = c_uint64()
        self._call("WintunGetAdapterLUID", None, c_void_p, POINTER(c_uint64))(self.adapter, byref(value))
        return value.value

    def receive(self):
        """The next packet, or None when the ring is empty."""
        size = c_uint32()
        pointer = self._receive(self.session, byref(size))
        if not pointer:
            code = ctypes.get_last_error()
            if code == ERROR_NO_MORE_ITEMS:
                return None
            raise ApiError("WintunReceivePacket", code)
        data = ctypes.string_at(pointer, size.value)
        self._release(self.session, pointer)
        return data

    def send(self, data):
        pointer = self._allocate(self.session, len(data))
        if not pointer:
            code = ctypes.get_last_error()
            if code == ERROR_BUFFER_OVERFLOW:
                return False  # ring full: the packet is lost and TCP retransmits
            raise ApiError("WintunAllocateSendPacket", code)
        ctypes.memmove(pointer, data, len(data))
        self._send(self.session, pointer)
        return True

    def wait(self, milliseconds):
        wait = _function("kernel32", "WaitForSingleObject", c_uint32, c_void_p, c_uint32)
        return wait(self.event, milliseconds)

    def close(self):
        if self.session:
            self._call("WintunEndSession", None, c_void_p)(self.session)
        if self.adapter:
            self._call("WintunCloseAdapter", None, c_void_p)(self.adapter)
        self.adapter = self.session = None


# -- IP Helper and sockets ------------------------------------------------------------------------------

IP_UNICAST_IF = 31  # ws2ipdef.h; IPv4 takes the index in network byte order, IPv6 in host byte order
SO_EXCLUSIVEADDRUSE = ~socket.SO_REUSEADDR  # winsock2.h


def bind_to_interface(sock, index):
    if sock.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, IP_UNICAST_IF, struct.pack("=I", index))
    else:
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", index))


def best_interface(address):
    index = c_uint32()
    packed = struct.unpack("=I", socket.inet_aton(address))[0]  # IPAddr: network order in memory
    function = _function("iphlpapi", "GetBestInterface", c_uint32, c_uint32, POINTER(c_uint32))
    _status("GetBestInterface", function(packed, byref(index)))
    return index.value


def interface_index(luid):
    value, index = c_uint64(luid), c_uint32()
    function = _function("iphlpapi", "ConvertInterfaceLuidToIndex", c_uint32, POINTER(c_uint64), POINTER(c_uint32))
    _status("ConvertInterfaceLuidToIndex", function(byref(value), byref(index)))
    return index.value


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", c_void_p), ("iSockaddrLength", c_int)]


class IP_ADDRESS_ENTRY(ctypes.Structure):
    """The common head of IP_ADAPTER_UNICAST_ADDRESS and IP_ADAPTER_DNS_SERVER_ADDRESS (iptypes.h)."""


IP_ADDRESS_ENTRY._fields_ = [("Length", c_uint32), ("Flags", c_uint32), ("Next", POINTER(IP_ADDRESS_ENTRY)),
                             ("Address", SOCKET_ADDRESS)]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    """The head of IP_ADAPTER_ADDRESSES_LH (iptypes.h), up to the fields used here."""


IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", c_uint32), ("IfIndex", c_uint32), ("Next", POINTER(IP_ADAPTER_ADDRESSES)), ("AdapterName", c_char_p),
    ("FirstUnicastAddress", POINTER(IP_ADDRESS_ENTRY)), ("FirstAnycastAddress", c_void_p),
    ("FirstMulticastAddress", c_void_p), ("FirstDnsServerAddress", POINTER(IP_ADDRESS_ENTRY)),
    ("DnsSuffix", c_wchar_p), ("Description", c_wchar_p), ("FriendlyName", c_wchar_p)]


def _ipv4_list(entry):
    found = []
    while entry:
        raw = ctypes.string_at(entry.contents.Address.lpSockaddr, 8)  # sockaddr_in: family, port, address
        if int.from_bytes(raw[:2], "little") == socket.AF_INET:
            found.append(socket.inet_ntoa(raw[4:8]))
        entry = entry.contents.Next
    return found


def adapter_info(index):
    """Friendly name, IPv4 addresses and IPv4 DNS servers of the interface with this index."""
    function = _function("iphlpapi", "GetAdaptersAddresses", c_uint32, c_uint32, c_uint32, c_void_p, c_void_p,
                         POINTER(c_uint32))
    size = c_uint32(32 * 1024)
    for _attempt in range(3):
        buffer = ctypes.create_string_buffer(size.value)
        code = function(socket.AF_INET, 0, None, buffer, byref(size))
        if code != ERROR_BUFFER_OVERFLOW:
            break
    _status("GetAdaptersAddresses", code)
    node = ctypes.cast(buffer, POINTER(IP_ADAPTER_ADDRESSES))
    while node:
        adapter = node.contents
        if adapter.IfIndex == index:
            return {"index": index, "name": adapter.FriendlyName,
                    "addresses": _ipv4_list(adapter.FirstUnicastAddress),
                    "dns": _ipv4_list(adapter.FirstDnsServerAddress)}
        node = adapter.Next
    raise OSError("no adapter with interface index %d" % index)


def physical_interface():
    """The interface that reaches the internet now. Call it before the adapter routes exist."""
    return adapter_info(best_interface("8.8.8.8"))


class MIB_TCPROW(ctypes.Structure):
    _fields_ = [("dwState", c_uint32), ("dwLocalAddr", c_uint32), ("dwLocalPort", c_uint32),
                ("dwRemoteAddr", c_uint32), ("dwRemotePort", c_uint32)]


def reset_connection(local, remote):
    """Delete one IPv4 TCP connection from the system's table (tcpmib.h: MIB_TCP_STATE_DELETE_TCB = 12)."""
    def address(value):
        return struct.unpack("=I", socket.inet_aton(value))[0]

    row = MIB_TCPROW(12, address(local[0]), socket.htons(local[1]), address(remote[0]), socket.htons(remote[1]))
    _status("SetTcpEntry", _function("iphlpapi", "SetTcpEntry", c_uint32, POINTER(MIB_TCPROW))(byref(row)))


# -- Windows Filtering Platform -------------------------------------------------------------------------

PROVIDER_KEY = "5b0e8a3d-7c41-4f2a-b8d9-1e6a0c94d201"  # ours, random
SUBLAYER_KEY = "c2f9d7b4-0a65-4e18-9c3f-8d7b51e6a302"  # ours, random

LAYERS = {  # fwpmu.h FWPM_LAYER_ALE_AUTH_{CONNECT,RECV_ACCEPT}_{V4,V6}
    "connect4": "c38d57d1-05a7-4c33-904f-7fbceee60e82",
    "accept4": "e1cd9fe7-f4b5-4273-96c0-592e487b8650",
    "connect6": "4a72393b-319f-44bc-84c3-ba54dcb3b6b4",
    "accept6": "a3b42c97-9f04-4672-b87e-cee9c483257f",
}
CONNECT, ALL_LAYERS = ("connect4", "connect6"), tuple(LAYERS)

FIELDS = {  # fwpmu.h FWPM_CONDITION_*
    "local_if": "4cd62a49-59c3-4969-b7f3-bda5d32890a4",     # IP_LOCAL_INTERFACE
    "remote_address": "b235ae9a-1d64-49b8-a44c-5ff3d9095045",
    "protocol": "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7",
    "local_port": "0c1ba1af-5765-453f-af22-a8f791ac775b",
    "remote_port": "c35a604d-d22b-4e1a-91b4-68f674ee674b",
    "app_id": "d78e1e87-8644-4ea5-9437-d809ecefc971",       # ALE_APP_ID
    "user_id": "af043a0a-b34d-4f86-979c-c90371af6e66",      # ALE_USER_ID
    "flags": "632ce23b-5167-435c-86d7-e903684aa80c",
}

ACTION_BLOCK, ACTION_PERMIT = 0x1001, 0x1002  # fwptypes.h: value | FWP_ACTION_FLAG_TERMINATING
MATCH_EQUAL, MATCH_FLAGS_ALL_SET = 0, 6       # FWP_MATCH_TYPE
CONDITION_FLAG_IS_LOOPBACK = 0x1
FILTER_PERSISTENT, FILTER_CLEAR_ACTION_RIGHT = 0x1, 0x8
PROVIDER_PERSISTENT = SUBLAYER_PERSISTENT = 0x1
RPC_C_AUTHN_WINNT = 10
FWP_ACTRL_MATCH_FILTER = 1                    # the "CC" right in the SDDL below
# FWP_DATA_TYPE
T_UINT8, T_UINT16, T_UINT32, T_UINT64, T_BYTE_ARRAY16, T_BYTE_BLOB, T_SD = 1, 2, 3, 4, 11, 12, 14
T_V4_MASK, T_V6_MASK = 0x100, 0x101
NOT_FOUND = (0x80320003, 0x80320005, 0x80320007, 0x80320008)  # FWP_E_{FILTER,PROVIDER,SUBLAYER,..}_NOT_FOUND


class FWP_BYTE_BLOB(ctypes.Structure):
    _fields_ = [("size", c_uint32), ("data", c_void_p)]


class FWP_V4_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [("addr", c_uint32), ("mask", c_uint32)]  # host byte order


class FWP_V6_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [("addr", c_uint8 * 16), ("prefixLength", c_uint8)]


class _Value(ctypes.Union):
    _fields_ = [("uint8", c_uint8), ("uint16", c_uint16), ("uint32", c_uint32), ("pointer", c_void_p),
                ("raw", c_uint64)]


class FWP_VALUE0(ctypes.Structure):  # also FWP_CONDITION_VALUE0
    _anonymous_ = ("value",)
    _fields_ = [("type", c_uint32), ("value", _Value)]


class FWPM_DISPLAY_DATA0(ctypes.Structure):
    _fields_ = [("name", c_wchar_p), ("description", c_wchar_p)]


class FWPM_FILTER_CONDITION0(ctypes.Structure):
    _fields_ = [("fieldKey", GUID), ("matchType", c_uint32), ("conditionValue", FWP_VALUE0)]


class FWPM_ACTION0(ctypes.Structure):
    _fields_ = [("type", c_uint32), ("filterType", GUID)]


class _Context(ctypes.Union):
    _fields_ = [("rawContext", c_uint64), ("providerContextKey", GUID)]


class FWPM_FILTER0(ctypes.Structure):
    _fields_ = [("filterKey", GUID), ("displayData", FWPM_DISPLAY_DATA0), ("flags", c_uint32),
                ("providerKey", POINTER(GUID)), ("providerData", FWP_BYTE_BLOB), ("layerKey", GUID),
                ("subLayerKey", GUID), ("weight", FWP_VALUE0), ("numFilterConditions", c_uint32),
                ("filterCondition", POINTER(FWPM_FILTER_CONDITION0)), ("action", FWPM_ACTION0),
                ("context", _Context), ("reserved", c_void_p), ("filterId", c_uint64),
                ("effectiveWeight", FWP_VALUE0)]


class FWPM_PROVIDER0(ctypes.Structure):
    _fields_ = [("providerKey", GUID), ("displayData", FWPM_DISPLAY_DATA0), ("flags", c_uint32),
                ("providerData", FWP_BYTE_BLOB), ("serviceName", c_wchar_p)]


class FWPM_SUBLAYER0(ctypes.Structure):
    _fields_ = [("subLayerKey", GUID), ("displayData", FWPM_DISPLAY_DATA0), ("flags", c_uint32),
                ("providerKey", POINTER(GUID)), ("providerData", FWP_BYTE_BLOB), ("weight", c_uint16)]


def service_sid(name):
    """The SID of ``NT SERVICE\\<name>``: S-1-5-80 plus the SHA-1 of the upper-cased UTF-16 name."""
    digest = hashlib.sha1(name.upper().encode("utf-16-le")).digest()
    return "S-1-5-80-" + "-".join(str(part) for part in struct.unpack("<5I", digest))


LAN4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
LAN6 = ("fc00::/7", "fe80::/10", "ff01::/16", "ff02::/16")


def filter_policy(apps, sid, luid, adapter_address, guarded_ports, allow_lan, lan_extra=()):
    """The filters, highest weight first, as (name, layers, action, weight, flags, conditions).

    Conditions on the same field are alternatives; different fields must all match (WFP's own rule).
    """
    guarded = [("remote_port", port) for port in guarded_ports]
    policy = [
        ("permit service SID and path", ALL_LAYERS, ACTION_PERMIT, 15, FILTER_CLEAR_ACTION_RIGHT,
         [("app_id", path) for path in apps] + [("user_id", sid)]),
        ("block guarded ports on loopback", CONNECT, ACTION_BLOCK, 14, 0, [("loopback", None)] + guarded),
        ("block guarded ports on the adapter address", ("connect4",), ACTION_BLOCK, 14, 0,
         [("remote_address", adapter_address + "/32")] + guarded),
        ("permit loopback", ALL_LAYERS, ACTION_PERMIT, 13, 0, [("loopback", None)]),
        ("permit the adapter", ALL_LAYERS, ACTION_PERMIT, 12, 0, [("local_if", luid)]),
        ("block port 53", ALL_LAYERS, ACTION_BLOCK, 11, 0, [("remote_port", 53)]),
        ("permit DHCPv4", ("connect4", "accept4"), ACTION_PERMIT, 10, 0,
         [("protocol", 17), ("local_port", 68), ("remote_port", 67)]),
        ("permit DHCPv6", ("connect6", "accept6"), ACTION_PERMIT, 10, 0,
         [("protocol", 17), ("local_port", 546), ("remote_port", 547)]),
    ]
    if allow_lan:
        policy.append(("permit LAN v4", ("connect4", "accept4"), ACTION_PERMIT, 10, 0,
                       [("remote_address", net) for net in LAN4 + tuple(lan_extra)]))
        policy.append(("permit LAN v6", ("connect6", "accept6"), ACTION_PERMIT, 10, 0,
                       [("remote_address", net) for net in LAN6]))
    policy.append(("block everything else", ALL_LAYERS, ACTION_BLOCK, 0, 0, []))
    return policy


def _security_descriptor(sid):
    """A self-relative descriptor that grants the filter-match right to ``sid``, as an FWP_BYTE_BLOB."""
    convert = _function("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorW", c_int, c_wchar_p,
                        c_uint32, POINTER(c_void_p), POINTER(c_uint32))
    pointer, size = c_void_p(), c_uint32()
    # Owner and group are needed for the access check WFP runs against the descriptor.
    if not convert("O:SYG:SYD:(A;;CC;;;%s)" % sid, 1, byref(pointer), byref(size)):  # SDDL_REVISION_1
        raise _last_error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
    buffer = ctypes.create_string_buffer(ctypes.string_at(pointer, size.value), size.value)
    _function("kernel32", "LocalFree", c_void_p, c_void_p)(pointer)
    blob = FWP_BYTE_BLOB(size.value, ctypes.addressof(buffer))
    return blob, buffer


class _Conditions:
    """Builds FWPM_FILTER_CONDITION0 arrays and keeps what they point at alive."""

    def __init__(self):
        self.keep, self.app_ids, self.allocated = [], {}, []

    def app_id(self, path):
        if path not in self.app_ids:
            get = _function("fwpuclnt", "FwpmGetAppIdFromFileName0", c_uint32, c_wchar_p,
                            POINTER(POINTER(FWP_BYTE_BLOB)))
            blob = POINTER(FWP_BYTE_BLOB)()
            _status("FwpmGetAppIdFromFileName0(%s)" % path, get(path, byref(blob)))
            self.app_ids[path] = blob
            self.allocated.append(ctypes.cast(blob, c_void_p))
        return self.app_ids[path]

    def _pointer(self, value, obj):
        self.keep.append(obj)
        value.pointer = ctypes.addressof(obj)

    def build(self, layer, conditions):
        """The array for one layer, or None when no alternative of some field exists in that family."""
        v6 = layer.endswith("6")
        built, wanted, matched = [], set(), set()
        for field, argument in conditions:
            condition = FWPM_FILTER_CONDITION0(matchType=MATCH_EQUAL)
            condition.fieldKey = GUID.of(FIELDS["flags" if field == "loopback" else field])
            value = condition.conditionValue
            wanted.add(field)
            if field == "loopback":
                condition.matchType = MATCH_FLAGS_ALL_SET
                value.type, value.uint32 = T_UINT32, CONDITION_FLAG_IS_LOOPBACK
            elif field == "protocol":
                value.type, value.uint8 = T_UINT8, argument
            elif field in ("local_port", "remote_port"):
                value.type, value.uint16 = T_UINT16, argument
            elif field == "local_if":
                value.type = T_UINT64
                self._pointer(value, c_uint64(argument))
            elif field == "app_id":
                value.type = T_BYTE_BLOB
                blob = self.app_id(argument)
                value.pointer = ctypes.cast(blob, c_void_p).value
            elif field == "user_id":
                value.type = T_SD
                blob, buffer = _security_descriptor(argument)
                self.keep.append(buffer)
                self._pointer(value, blob)
            elif field == "remote_address":
                text, prefix = argument.split("/")
                prefix = int(prefix)
                if (":" in text) != v6:
                    continue
                if v6:
                    value.type = T_V6_MASK
                    address = (c_uint8 * 16)(*socket.inet_pton(socket.AF_INET6, text))
                    self._pointer(value, FWP_V6_ADDR_AND_MASK(address, prefix))
                else:
                    value.type = T_V4_MASK
                    address = int.from_bytes(socket.inet_aton(text), "big")
                    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
                    self._pointer(value, FWP_V4_ADDR_AND_MASK(address, mask))
            built.append(condition)
            matched.add(field)
        if matched != wanted:
            return None
        array = (FWPM_FILTER_CONDITION0 * len(built))(*built)
        self.keep.append(array)
        return array

    def free(self):
        free = _function("fwpuclnt", "FwpmFreeMemory0", None, POINTER(c_void_p))
        for pointer in self.allocated:
            free(byref(pointer))
        self.allocated = []


class Engine:
    """A non-dynamic WFP session: what it adds outlives the process."""

    def __enter__(self):
        open_engine = _function("fwpuclnt", "FwpmEngineOpen0", c_uint32, c_wchar_p, c_uint32, c_void_p, c_void_p,
                                POINTER(c_void_p))
        self.handle = c_void_p()
        _status("FwpmEngineOpen0", open_engine(None, RPC_C_AUTHN_WINNT, None, None, byref(self.handle)))
        return self

    def __exit__(self, *exc):
        _function("fwpuclnt", "FwpmEngineClose0", c_uint32, c_void_p)(self.handle)

    def transaction(self, operation):
        _status("FwpmTransactionBegin0",
                _function("fwpuclnt", "FwpmTransactionBegin0", c_uint32, c_void_p, c_uint32)(self.handle, 0))
        try:
            result = operation()
            _status("FwpmTransactionCommit0",
                    _function("fwpuclnt", "FwpmTransactionCommit0", c_uint32, c_void_p)(self.handle))
        except BaseException:
            _function("fwpuclnt", "FwpmTransactionAbort0", c_uint32, c_void_p)(self.handle)
            raise
        return result

    def our_filters(self):
        """(filter id, flags, name) of every filter of our provider."""
        create = _function("fwpuclnt", "FwpmFilterCreateEnumHandle0", c_uint32, c_void_p, c_void_p, POINTER(c_void_p))
        enum = _function("fwpuclnt", "FwpmFilterEnum0", c_uint32, c_void_p, c_void_p, c_uint32,
                         POINTER(POINTER(POINTER(FWPM_FILTER0))), POINTER(c_uint32))
        destroy = _function("fwpuclnt", "FwpmFilterDestroyEnumHandle0", c_uint32, c_void_p, c_void_p)
        free = _function("fwpuclnt", "FwpmFreeMemory0", None, POINTER(c_void_p))
        handle, found = c_void_p(), []
        ours = bytes(GUID.of(PROVIDER_KEY))
        _status("FwpmFilterCreateEnumHandle0", create(self.handle, None, byref(handle)))  # no template: all
        try:
            while True:
                entries, count = POINTER(POINTER(FWPM_FILTER0))(), c_uint32()
                _status("FwpmFilterEnum0", enum(self.handle, handle, 512, byref(entries), byref(count)))
                for i in range(count.value):
                    item = entries[i].contents
                    if item.providerKey and bytes(item.providerKey.contents) == ours:
                        found.append((item.filterId, item.flags, item.displayData.name))
                if entries:
                    pointer = ctypes.cast(entries, c_void_p)
                    free(byref(pointer))
                if count.value < 512:
                    return found
        finally:
            destroy(self.handle, handle)

    def _delete(self):
        delete = _function("fwpuclnt", "FwpmFilterDeleteById0", c_uint32, c_void_p, c_uint64)
        filters = self.our_filters()
        for filter_id, _flags, _name in filters:
            _status("FwpmFilterDeleteById0(%d)" % filter_id, delete(self.handle, filter_id))
        for name, key in (("FwpmSubLayerDeleteByKey0", SUBLAYER_KEY), ("FwpmProviderDeleteByKey0", PROVIDER_KEY)):
            guid = GUID.of(key)
            code = _function("fwpuclnt", name, c_uint32, c_void_p, POINTER(GUID))(self.handle, byref(guid))
            if code not in NOT_FOUND:
                _status(name, code)
        return len(filters)

    def _add(self, policy, log):
        provider = FWPM_PROVIDER0(providerKey=GUID.of(PROVIDER_KEY), flags=PROVIDER_PERSISTENT)
        provider.displayData = FWPM_DISPLAY_DATA0("ProxyWall PoC", "ProxyWall experiment")
        add = _function("fwpuclnt", "FwpmProviderAdd0", c_uint32, c_void_p, POINTER(FWPM_PROVIDER0), c_void_p)
        _status("FwpmProviderAdd0", add(self.handle, byref(provider), None))
        key = GUID.of(PROVIDER_KEY)
        sublayer = FWPM_SUBLAYER0(subLayerKey=GUID.of(SUBLAYER_KEY), flags=SUBLAYER_PERSISTENT, weight=0xFFFF)
        sublayer.displayData = FWPM_DISPLAY_DATA0("ProxyWall PoC", "kill switch")
        sublayer.providerKey = ctypes.pointer(key)
        add = _function("fwpuclnt", "FwpmSubLayerAdd0", c_uint32, c_void_p, POINTER(FWPM_SUBLAYER0), c_void_p)
        _status("FwpmSubLayerAdd0", add(self.handle, byref(sublayer), None))
        add = _function("fwpuclnt", "FwpmFilterAdd0", c_uint32, c_void_p, POINTER(FWPM_FILTER0), c_void_p,
                        POINTER(c_uint64))
        builder, added = _Conditions(), []
        try:
            for name, layers, action, weight, flags, conditions in policy:
                for layer in layers:
                    array = builder.build(layer, conditions)
                    if array is None:
                        continue
                    item = FWPM_FILTER0(flags=flags | FILTER_PERSISTENT, numFilterConditions=len(array))
                    title = "%s [%s]" % (name, layer)
                    item.displayData = FWPM_DISPLAY_DATA0(title, "")
                    item.providerKey = ctypes.pointer(key)
                    item.layerKey = GUID.of(LAYERS[layer])
                    item.subLayerKey = GUID.of(SUBLAYER_KEY)
                    item.weight.type, item.weight.uint8 = T_UINT8, weight
                    if len(array):
                        item.filterCondition = ctypes.cast(array, POINTER(FWPM_FILTER_CONDITION0))
                    item.action.type = action
                    filter_id = c_uint64()
                    _status("FwpmFilterAdd0(%s)" % title, add(self.handle, byref(item), None, byref(filter_id)))
                    log("filter %d added: weight %d action 0x%X %s" % (filter_id.value, weight, action, title))
                    added.append(filter_id.value)
        finally:
            builder.free()
        return added


def wfp_apply(policy, log):
    """Replace all our filters with ``policy`` in one transaction."""
    with Engine() as engine:
        def operation():
            engine._delete()
            return engine._add(policy, log)

        return engine.transaction(operation)


def wfp_remove():
    with Engine() as engine:
        return engine.transaction(engine._delete)


def wfp_filters():
    with Engine() as engine:
        return engine.our_filters()


# -- Services -------------------------------------------------------------------------------------------

SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS = 0xF003F, 0xF01FF
SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL = 0x10, 3, 1
SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED = 5, 1
STOPPED, START_PENDING, STOP_PENDING, RUNNING = 1, 2, 3, 4
CONTROL_STOP, CONTROL_INTERROGATE, CONTROL_SHUTDOWN = 1, 4, 5
ACCEPT_STOP, ACCEPT_SHUTDOWN = 0x1, 0x4
ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_EXISTS = 1060, 1062, 1073


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [(name, c_uint32) for name in ("dwServiceType", "dwCurrentState", "dwControlsAccepted",
                                              "dwWin32ExitCode", "dwServiceSpecificExitCode", "dwCheckPoint",
                                              "dwWaitHint")]


class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = SERVICE_STATUS._fields_ + [("dwProcessId", c_uint32), ("dwServiceFlags", c_uint32)]


class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [("lpServiceName", c_wchar_p), ("lpServiceProc", c_void_p)]


def _close_service(handle):
    _function("advapi32", "CloseServiceHandle", c_int, c_void_p)(handle)


def _manager():
    handle = _function("advapi32", "OpenSCManagerW", c_void_p, c_wchar_p, c_wchar_p, c_uint32)(
        None, None, SC_MANAGER_ALL_ACCESS)
    if not handle:
        raise _last_error("OpenSCManagerW")
    return handle


def _open_service(name):
    manager = _manager()
    try:
        handle = _function("advapi32", "OpenServiceW", c_void_p, c_void_p, c_wchar_p, c_uint32)(
            manager, name, SERVICE_ALL_ACCESS)
        if not handle:
            raise _last_error("OpenServiceW")
        return handle
    finally:
        _close_service(manager)


def service_install(name, command):
    """Create the service (demand start, LocalSystem) with an unrestricted service SID."""
    create = _function("advapi32", "CreateServiceW", c_void_p, c_void_p, c_wchar_p, c_wchar_p, c_uint32, c_uint32,
                       c_uint32, c_uint32, c_wchar_p, c_wchar_p, c_void_p, c_wchar_p, c_wchar_p, c_wchar_p)
    manager = _manager()
    try:
        handle = create(manager, name, name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                        SERVICE_ERROR_NORMAL, command, None, None, None, None, None)
        if not handle:
            raise _last_error("CreateServiceW")
    finally:
        _close_service(manager)
    try:
        info = c_uint32(SERVICE_SID_TYPE_UNRESTRICTED)  # SERVICE_SID_INFO
        change = _function("advapi32", "ChangeServiceConfig2W", c_int, c_void_p, c_uint32, c_void_p)
        if not change(handle, SERVICE_CONFIG_SERVICE_SID_INFO, byref(info)):
            raise _last_error("ChangeServiceConfig2W")
    finally:
        _close_service(handle)


def service_start(name):
    handle = _open_service(name)
    try:
        start = _function("advapi32", "StartServiceW", c_int, c_void_p, c_uint32, c_void_p)
        if not start(handle, 0, None):
            raise _last_error("StartServiceW")
    finally:
        _close_service(handle)


def service_state(name):
    """(state, process id, exit code), or None when there is no such service."""
    try:
        handle = _open_service(name)
    except ApiError as error:
        if error.code == ERROR_SERVICE_DOES_NOT_EXIST:
            return None
        raise
    try:
        query = _function("advapi32", "QueryServiceStatusEx", c_int, c_void_p, c_int, c_void_p, c_uint32,
                          POINTER(c_uint32))
        status, needed = SERVICE_STATUS_PROCESS(), c_uint32()
        if not query(handle, 0, byref(status), ctypes.sizeof(status), byref(needed)):  # SC_STATUS_PROCESS_INFO
            raise _last_error("QueryServiceStatusEx")
        return status.dwCurrentState, status.dwProcessId, status.dwWin32ExitCode
    finally:
        _close_service(handle)


def service_stop(name):
    handle = _open_service(name)
    try:
        control = _function("advapi32", "ControlService", c_int, c_void_p, c_uint32, POINTER(SERVICE_STATUS))
        if not control(handle, CONTROL_STOP, byref(SERVICE_STATUS())):
            code = ctypes.get_last_error()
            if code != ERROR_SERVICE_NOT_ACTIVE:
                raise ApiError("ControlService", code)
    finally:
        _close_service(handle)


def service_delete(name):
    handle = _open_service(name)
    try:
        if not _function("advapi32", "DeleteService", c_int, c_void_p)(handle):
            raise _last_error("DeleteService")
    finally:
        _close_service(handle)


def run_service(name, main, stop):
    """Hand this process to the service control manager.

    ``main(report_running)`` is the service; ``stop()`` is called from the control handler's thread.
    """
    main_type = ctypes.WINFUNCTYPE(None, c_uint32, c_void_p)
    handler_type = ctypes.WINFUNCTYPE(c_uint32, c_uint32, c_uint32, c_void_p, c_void_p)
    set_status = _function("advapi32", "SetServiceStatus", c_int, c_void_p, POINTER(SERVICE_STATUS))
    register = _function("advapi32", "RegisterServiceCtrlHandlerExW", c_void_p, c_wchar_p, handler_type, c_void_p)
    state = {}

    def report(current, exit_code=0):
        status = SERVICE_STATUS(SERVICE_WIN32_OWN_PROCESS, current, 0, exit_code, 0, 0, 0)
        if current == RUNNING:
            status.dwControlsAccepted = ACCEPT_STOP | ACCEPT_SHUTDOWN
        if current in (START_PENDING, STOP_PENDING):
            status.dwWaitHint = 60000
        set_status(state["handle"], byref(status))

    def handler(control, _event_type, _event_data, _context):
        if control in (CONTROL_STOP, CONTROL_SHUTDOWN):
            report(STOP_PENDING)
            stop()
            return 0
        return 0 if control == CONTROL_INTERROGATE else 120  # ERROR_CALL_NOT_IMPLEMENTED

    handler_pointer = handler_type(handler)

    def service_main(_argc, _argv):
        state["handle"] = register(name, handler_pointer, None)
        report(START_PENDING)
        code = 0
        try:
            main(lambda: report(RUNNING))
        except BaseException:
            code = 1066  # ERROR_SERVICE_SPECIFIC_ERROR; main has logged the reason
        report(STOPPED, code)

    main_pointer = main_type(service_main)
    table = (SERVICE_TABLE_ENTRYW * 2)(
        SERVICE_TABLE_ENTRYW(name, ctypes.cast(main_pointer, c_void_p)), SERVICE_TABLE_ENTRYW(None, None))
    dispatch = _function("advapi32", "StartServiceCtrlDispatcherW", c_int, POINTER(SERVICE_TABLE_ENTRYW))
    if not dispatch(table):
        raise _last_error("StartServiceCtrlDispatcherW")
