"""
Clean Zeekr BLE Protocol Library for Home Assistant Integration
Only includes the methods and definitions actually needed.
"""

from __future__ import annotations

import json
import logging
import struct
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, List, Optional, Tuple

from Crypto.Cipher import DES
_LOGGER = logging.getLogger(__name__)


# ============== BLE Characteristics ==============
GATT_CHAR_NOTIFY = "0000ff02-0000-1000-8000-00805f9b34fb"
GATT_CHAR_NOTIFY2 = "0000abf2-0000-1000-8000-00805f9b34fb"
GATT_CHAR_WNR = "0000abf1-0000-1000-8000-00805f9b34fb"


# ============== Opcodes ==============
class OPC(IntEnum):
    # Authentication
    IDENTITY_AUTH = 0xFE
    
    # Session management
    SYNC_TIME_CMD = 0xB0
    HEARTBEAT = 0xB5
    AUTH_CHARGE_CMD = 0xB4
    STOP_CHARGE_CMD = 0xB6
    
    # Power control
    POWER_CONTROL = 0xC0
    QUERY_POWER_PERCENT = 0xE0
    QUERY_HOME_CURRENT = 0xA9
    
    # Information queries
    CHARGE_POINT_BASIC_INFORMATION = 0xC1
    CHARGE_POINT_EMPLOY_INFORMATION = 0xC2
    BLUETOOTH_DEVICE_INFORMATION = 0xC8


# ============== Response Status Codes ==============
RESPONSE_STATUS_TEXT = {
    0x00: "SUCCESS",
    0x11: "PARSE_ERROR",
    0x12: "NO_PERMISSION",
    0x13: "REJECTED",
    0x14: "CMD_NOT_EXIST",
    0x15: "CMD_NOT_SUPPORTED",
    0x16: "TOKEN_TIMEOUT",
    0x50: "DEVICE_ERROR",
    0x51: "CMD_EXECUTE_FAILURE",
}


# ============== Heartbeat State Mapping ==============
@dataclass
class StateMapping:
    """Heartbeat state mapping for status codes."""
    car_connected: bool
    charging: bool
    state: str


HEARTBEAT_STATE_MAPPING = {
    0x00: StateMapping(car_connected=False, charging=False, state="available"),
    0x01: StateMapping(car_connected=True, charging=False, state="preparing"),
    0x02: StateMapping(car_connected=True, charging=False, state="suspended_ev"),
    0x03: StateMapping(car_connected=True, charging=False, state="reserved"),
    0x04: StateMapping(car_connected=True, charging=False, state="suspended_evse"),
    0x05: StateMapping(car_connected=True, charging=False, state="charging_break_off"),
    0x06: StateMapping(car_connected=True, charging=True, state="charging"),
    0x07: StateMapping(car_connected=True, charging=False, state="pausing"),
    0x08: StateMapping(car_connected=True, charging=False, state="finishing"),
    0x0E: StateMapping(car_connected=False, charging=False, state="unavailable"),
    0x0F: StateMapping(car_connected=False, charging=False, state="faulted"),
    0xC0: StateMapping(car_connected=False, charging=False, state="available"),  # Alternative format
}


def map_heartbeat_status_code(status_code: int) -> Optional[StateMapping]:
    """Map a heartbeat status code to its state information."""
    return HEARTBEAT_STATE_MAPPING.get(status_code)


# ============== Data Models ==============
@dataclass
class HeartbeatState:
    """Parsed heartbeat state information."""
    car_connected: bool = False
    charging: bool = False
    state: str = "unknown"
    port: int = 0
    timestamp: float = 0.0  # Unix timestamp when heartbeat was received
    seconds_ago: float = 0.0  # Seconds since last heartbeat
    telemetry: Optional[B5Telemetry] = None  # Detailed telemetry data for 21-byte payloads
    temperature_c: Optional[int] = None  # Charger temperature when present


@dataclass
class PowerStatus:
    """Power status information from 0xE0 query."""
    limit_amps: int = 0  # Current limit setting (byte 2)
    max_current_capacity: int = 0  # Maximum current capacity of device (byte 1)
    configured_limit_amps: int = 0  # Configured limit from tail (if present)


@dataclass
class CurrentConfig:
    """Current configuration information."""
    max_current_capacity_a: Optional[int] = None
    present_current_limit_a: Optional[int] = None
    grid_capacity_a: Optional[int] = None
    home_cfg_hex: Optional[str] = None
    grid_phase: Optional[int] = None
    earthing_sys: Optional[int] = None
    solar_pv: Optional[int] = None
    solar_phase: Optional[int] = None


@dataclass
class B5Telemetry:
    """Full heartbeat telemetry during active charging.

    Zeekr 21-byte layout, little-endian. Confirmed on a single-phase 7 kW Neo
    against the vendor app (voltage, current and energy to 0.01 kWh) and against
    wall-clock time (runtime), over a 281 s session:
    - Byte 0: state (0x06 = charging)
    - Byte 1: port
    - Bytes 2-5: session sequence number (constant during a session)
    - Bytes 6-7: session energy (0.01 kWh), counts up from 0 per session
    - Bytes 8-9: line voltage (0.01 V)
    - Bytes 10-11: reserved (0)
    - Bytes 12-13: charge current (0.01 A)
    - Bytes 14-17: session runtime (seconds)
    - Byte 18: 15, constant (unknown)
    - Byte 19: 1, constant (possibly number of phases in use)
    - Byte 20: internal temperature (C). Unconfirmed: it read a constant 30 over
      the 5 minute capture, but no other byte in the frame is a plausible
      temperature, and it sits where the Raedian layout has its temperature.

    This is the Raedian layout below without the L2/L3 blocks. The older reading
    of this layout (energy in bytes 14-15, runtime in 15-16, "phase flags" in 6-7)
    was wrong: it read the energy as phase flags and the runtime as energy.

    Raedian (Neo, single-phase connection) sends a 33-byte payload instead,
    see RAEDIAN_TELEMETRY_LEN and _parse_b5_telemetry_raedian().
    """
    state: int
    port: int
    charge_order_seq: int  # 4-byte sequence number
    charge_electricity_centikwh: int  # Energy in 0.01 kWh units
    charge_voltage_centi_v: int  # Voltage in 0.01 V units
    charge_current_centi_a: int  # Current in 0.01 A units
    charge_duration_seconds: int  # Duration in seconds (session runtime)
    phase_flags: int = 0  # Phase bitmask (0 = single phase)
    state_repeat: int = 0  # State byte echoed later in payload
    port_hint: int = 0  # Raw byte 1 value for reference/debugging
    checksum: int = 0  # Trailer byte captured from payload
    session_energy_kwh_exact: float = 0.0
    temperature_c: Optional[int] = None  # Charger temperature derived from heartbeat
    layout: str = "zeekr21"  # Payload layout: "zeekr21" or "raedian33"
    # L2/L3 values, only available on the Raedian layout (None otherwise)
    l2_voltage_centi_v: Optional[int] = None
    l2_current_centi_a: Optional[int] = None
    l3_voltage_centi_v: Optional[int] = None
    l3_current_centi_a: Optional[int] = None

    @property
    def voltage_v(self) -> float:
        return self.charge_voltage_centi_v / 100.0

    @property
    def current_a(self) -> float:
        return self.charge_current_centi_a / 100.0

    @property
    def session_energy_kwh(self) -> float:
        if self.session_energy_kwh_exact:
            return self.session_energy_kwh_exact
        return self.charge_electricity_centikwh / 100.0

    @property
    def session_runtime_seconds(self) -> int:
        return self.charge_duration_seconds

    @property
    def sequence_number(self) -> int:
        return self.charge_order_seq

    @property
    def phase_voltage_v(self) -> tuple[Optional[float], Optional[float], Optional[float]]:
        """Voltage per phase (L1, L2, L3). L2/L3 are None when the layout doesn't carry them."""
        return tuple(
            v / 100.0 if v is not None else None
            for v in (self.charge_voltage_centi_v, self.l2_voltage_centi_v, self.l3_voltage_centi_v)
        )

    @property
    def phase_current_a(self) -> tuple[Optional[float], Optional[float], Optional[float]]:
        """Current per phase (L1, L2, L3). L2/L3 are None when the layout doesn't carry them."""
        return tuple(
            a / 100.0 if a is not None else None
            for a in (self.charge_current_centi_a, self.l2_current_centi_a, self.l3_current_centi_a)
        )

    @property
    def phase_power_w(self) -> tuple[Optional[float], Optional[float], Optional[float]]:
        """Power per phase (L1, L2, L3) in watts, calculated as voltage x current."""
        return tuple(
            v * a if v is not None and a is not None else None
            for v, a in zip(self.phase_voltage_v, self.phase_current_a)
        )


# ============== Frame Building ==============
def _hex(data: bytes | bytearray | None) -> str:
    return "" if not data else data.hex(" ")


def build_header(
    payload_len: int,
    b0: int = 0x00,
    b1: int = 0x00,
    b4: int = 0x00,
) -> bytes:
    """Build a 5-byte header for frames.

    Current working model:
    - byte 0: sequence / reserved
    - byte 1: flags / control
    - byte 2: payload length low
    - byte 3: payload length high
    - byte 4: port / reserved

    We keep this flexible because the Zeekr app appears to send richer
    headers than the original all-zero implementation.
    """
    if payload_len < 0:
        payload_len = 0
    lo = payload_len & 0xFF
    hi = (payload_len >> 8) & 0xFF
    return bytes([
        b0 & 0xFF,
        b1 & 0xFF,
        lo,
        hi,
        b4 & 0xFF,
    ])


# Header bytes the Zeekr app puts on every session request (Nora framing only).
SESSION_HEADER_FLAGS = 0x1B
SESSION_HEADER_PORT = 0x01


def _compute_checksum(prefix: bytes, token: bytes, payload: bytes) -> int:
    """Compute XOR checksum for frame."""
    checksum = 0
    for b in prefix:
        checksum ^= b
    for b in token:
        checksum ^= b
    for b in payload:
        checksum ^= b
    return checksum & 0xFF


def pack_frame_request(op: int, token: bytes, payload: bytes = b"", header: Optional[bytes] = None) -> bytes:
    """Pack a request frame (0xFE format)."""
    assert len(token) == 8, "token must be 8 bytes"
    h = header if header is not None else build_header(len(payload))
    if len(h) != 5:
        raise ValueError("header must be 5 bytes")

    frame = bytearray()
    frame.append(0xFE)  # SOF
    frame.append(op & 0xFF)  # Opcode
    frame.extend(h)  # Header

    # Placeholder checksum
    frame.append(0x00)
    frame.extend(token)  # Token
    frame.extend(payload)  # Payload

    # Compute and set checksum
    checksum = _compute_checksum(frame[:7], token, payload)
    frame[7] = checksum

    packed = bytes(frame)

    _LOGGER.debug(
        "PACK opcode=0x%02X header=[%s] checksum=0x%02X token=[%s] payload=[%s] frame=[%s]",
        op & 0xFF,
        _hex(h),
        checksum,
        _hex(token),
        _hex(payload),
        _hex(packed),
    )

    return packed


# ============== Nora framing ==============
# Models whose firmware needs the app-style framing below. Matched against the
# "model_number" the charger reports in its 0xC1 basic-info reply.
NORA_MODELS = frozenset({"nora"})


def is_nora_model(model: Any) -> bool:
    """Return True if the reported model needs Nora framing."""
    return str(model or "").strip().lower() in NORA_MODELS


def apply_nora_framing(frame: bytes) -> bytes:
    """Rewrite a standard request frame the way Zeekr Nora firmware expects.

    Observed on a Nora (serial EC140F3A, software V1.1.0), 2026-11-28:
    - requests with an empty payload (0xB5, 0xA9, 0xE0, 0xE6, 0xB4, 0xB6) are
      silently ignored; the app sends a port byte instead (0x00 for stop);
    - the app's header carries H1=0x1B and H4=port.
    The identity frame (0xFE) and non-request frames are returned unchanged.
    """
    if len(frame) < 16 or frame[0] != 0xFE or frame[1] == OPC.IDENTITY_AUTH:
        return frame
    op = frame[1]
    token = frame[8:16]
    payload = frame[16:]
    if not payload:
        payload = b"\x00" if op == OPC.STOP_CHARGE_CMD else bytes([SESSION_HEADER_PORT])
    header = build_header(len(payload), b1=SESSION_HEADER_FLAGS, b4=SESSION_HEADER_PORT)
    return pack_frame_request(op, token, payload, header=header)


# ============== Frame Parsing ==============
def parse_frame(data: bytes) -> Any:
    """Parse AA/FE framed packets."""
    if not data or len(data) < 2:
        raise ValueError("frame too short")

    sof = data[0]
    op = data[1]
    
    _LOGGER.debug("PARSE raw=[%s]", _hex(data))

    if sof == 0xAA:  # Response frame
        # Frame structure: AA | OPC | H0 H1 H2 H3 H4 | CHK | T0..T7 | PAYLOAD | TAIL
        if len(data) < 1 + 1 + 5 + 1 + 8:
            raise ValueError("AA frame too short")

        header = data[2:7]
        payload_len = header[2] | (header[3] << 8)
        checksum_byte = data[7]  # Checksum at position 7

        # Token starts after the checksum (position 8)
        token_start = 8
        token_end = token_start + 8
        token = data[token_start:token_end]

        # Payload starts after the token
        payload_start = token_end
        payload_end = payload_start + payload_len
        if payload_end > len(data):
            raise ValueError("AA frame payload incomplete")

        payload = data[payload_start:payload_end]
        
        # FIXED: Only take 1 byte as tail if it's not the start of a new frame (0xAA)
        # This matches the working protocol implementation
        tail = b""
        if payload_end < len(data):
            nxt = data[payload_end]
            if nxt != 0xAA:
                tail = data[payload_end:payload_end+1]

        class ParsedFrame:
            def __init__(self):
                self.sof = sof
                self.opcode = op
                self.header = header
                self.status = header[0] if len(header) > 0 else 0
                self.checksum = checksum_byte
                self.token = token
                self.payload = payload
                self.tail = tail

        return ParsedFrame()

    elif sof == 0xFE:  # Request frame
        if len(data) < 16:
            raise ValueError("FE frame too short")

        # FE frame structure:
        # FE | OPC | H0 H1 H2 H3 H4 | CHK | T0..T7 | PAYLOAD
        header = data[2:7]
        payload_len = header[2] | (header[3] << 8)
        checksum_byte = data[7]
        token = data[8:16]
        payload = data[16:16 + payload_len]

        if len(payload) != payload_len:
            raise ValueError("FE frame payload incomplete")

        class ParsedFrame:
            def __init__(self):
                self.sof = sof
                self.opcode = op
                self.header = header
                self.status = None
                self.checksum = checksum_byte
                self.token = token
                self.payload = payload
                self.tail = b""

        return ParsedFrame()

    else:
        raise ValueError("unknown SOF")


# ============== Authentication ==============
def _pkcs5_pad(data: bytes, block_size: int = 8) -> bytes:
    """PKCS5 padding for DES encryption."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def build_identity_frame(serial: str, station_id: int) -> bytes:
    """Build the identity authentication frame."""
    # Build identity payload
    block = bytearray(0x30)
    
    serial_clean = serial.replace("-", "").upper()
    if len(serial_clean) < 8:
        raise ValueError("Serial must be at least 8 characters")
    block[0:8] = serial_clean.encode("ascii")[:8]
    
    block[0x14] = 0x02  # auth level
    block[0x15] = 0x01  # client type
    
    station_ascii = str(station_id).encode("ascii")
    if len(station_ascii) > 0x0f:
        raise ValueError("Station ID too long")
    block[0x16 : 0x16 + len(station_ascii)] = station_ascii
    
    # Encrypt with DES
    padded = _pkcs5_pad(bytes(block), 8)
    cipher = DES.new(b"ucserver", DES.MODE_ECB)
    ciphertext = cipher.encrypt(padded)
    
    # Build frame
    body = bytearray(0x82)
    body[0:2] = b"\x80\x00"
    body[2 : 2 + len(ciphertext)] = ciphertext
    
    token_zero = b"\x00" * 8
    header = build_header(len(body))
    return pack_frame_request(OPC.IDENTITY_AUTH, token_zero, bytes(body), header=header)




def extract_token_from_response(pf) -> Optional[bytes]:
    """Extract session token from authentication response (V1)."""
    if pf.payload:
        extra = getattr(pf, "tail", b"") or b""
        if len(extra) == 1 and len(pf.payload) >= 7:
            return pf.payload[-7:] + extra
        elif len(pf.payload) >= 8:
            return pf.payload[-8:]
    return pf.token


# ============== Command Builders ==============
def cmd_sync_time(token: bytes, tz_minutes: Optional[int] = None) -> bytes:
    """Build a time sync command."""
    if tz_minutes is None:
        tz_minutes = 0
    epoch = int(time.time())
    payload = struct.pack("<IH", epoch & 0xFFFFFFFF, tz_minutes & 0xFFFF)
    return pack_frame_request(OPC.SYNC_TIME_CMD, token, payload)


def cmd_heartbeat(token: bytes) -> bytes:
    """Build a heartbeat command."""
    return pack_frame_request(OPC.HEARTBEAT, token, b"")


def cmd_query_power_percent(token: bytes) -> bytes:
    """Build a power status query command."""
    return pack_frame_request(OPC.QUERY_POWER_PERCENT, token, b"")


def cmd_query_home_current(token: bytes) -> bytes:
    """Build a home current configuration query command."""
    return pack_frame_request(OPC.QUERY_HOME_CURRENT, token, b"")


def cmd_set_current_limit(token: bytes, port: int, amps: int) -> bytes:
    """Build a current limit set command."""
    payload = bytes([port & 0xFF, amps & 0xFF])
    return pack_frame_request(OPC.POWER_CONTROL, token, payload)


def cmd_auth_charge(token: bytes) -> bytes:
    """Build an authorize/start charge command."""
    return pack_frame_request(OPC.AUTH_CHARGE_CMD, token, b"")


def cmd_stop_charge(token: bytes) -> bytes:
    """Build a stop charge command."""
    return pack_frame_request(OPC.STOP_CHARGE_CMD, token, b"")


def cmd_get_basic_info(token: bytes) -> bytes:
    """Build a basic information query command."""
    return pack_frame_request(OPC.CHARGE_POINT_BASIC_INFORMATION, token, b"")


def cmd_get_employ_info(token: bytes) -> bytes:
    """Build an employment information query command."""
    return pack_frame_request(OPC.CHARGE_POINT_EMPLOY_INFORMATION, token, b"")


def cmd_get_ble_info(token: bytes) -> bytes:
    """Build a BLE device information query command."""
    return pack_frame_request(OPC.BLUETOOTH_DEVICE_INFORMATION, token, b"")


# ============== Response Parsers ==============
ZEEKR_TELEMETRY_LEN = 21
RAEDIAN_TELEMETRY_LEN = 33
TELEMETRY_LENGTHS = (ZEEKR_TELEMETRY_LEN, RAEDIAN_TELEMETRY_LEN)

# Telemetry frames only arrive while the charger delivers power (about every 15 s).
# After charging stops the last frame stays cached, so its live values would freeze.
TELEMETRY_STALE_SECONDS = 60


def zero_live_telemetry_values(telemetry: dict) -> dict:
    """Return a copy of a telemetry dict with power and current set to 0.

    Used when the cached telemetry frame is stale (charging stopped). Voltage,
    session energy, runtime and temperature keep their last value: the session
    totals stay meaningful until the next session starts.
    """
    result = dict(telemetry)
    for key, value in telemetry.items():
        is_live = key in ("power_w", "current_a") or key.startswith(("power_l", "current_l"))
        if is_live and value is not None:
            result[key] = 0
    return result


def _parse_b5_telemetry_raedian(payload: bytes) -> Optional[B5Telemetry]:
    """Parse the 33-byte B5 telemetry payload sent by Raedian chargers.

    Observed on a Raedian Neo (22 kW model, connected single-phase) while
    charging, all values little-endian:
    - Byte 0: state (0x06 = charging)
    - Byte 1: port
    - Bytes 2-5: session sequence number (constant during a session)
    - Bytes 6-7: session energy (0.01 kWh), counts up from 0 per session
    - Bytes 8-25: three 6-byte phase blocks (L1 at 8, L2 at 14, L3 at 20),
      each: voltage (0.01 V, 2 bytes) | unknown (2 bytes, 0) | current (0.01 A, 2 bytes)
    - Bytes 26-29: session runtime (seconds)
    - Byte 30: 32, constant (possibly max current per phase in A)
    - Byte 31: 1, constant (possibly number of phases in use)
    - Byte 32: internal temperature (°C), rises slowly while charging

    Energy, L1 voltage/current and runtime are confirmed against a 17-minute
    capture: V x I integrated over time matches the energy counter within 0.01 kWh.
    The L2/L3 blocks are inferred from the repeating layout:
    on a single-phase connection they read 0.10 V and 0 A (floating phases).
    They still need confirming on a 3-phase connection.
    """
    if len(payload) != RAEDIAN_TELEMETRY_LEN:
        return None

    session_energy_centikwh = int.from_bytes(payload[6:8], "little")

    return B5Telemetry(
        state=payload[0],
        port=payload[1],
        charge_order_seq=int.from_bytes(payload[2:6], "little"),
        charge_electricity_centikwh=session_energy_centikwh,
        charge_voltage_centi_v=int.from_bytes(payload[8:10], "little"),
        charge_current_centi_a=int.from_bytes(payload[12:14], "little"),
        charge_duration_seconds=int.from_bytes(payload[26:30], "little"),
        phase_flags=int.from_bytes(payload[10:12], "little"),
        port_hint=payload[1],
        session_energy_kwh_exact=session_energy_centikwh / 100.0,
        temperature_c=payload[32],
        layout="raedian33",
        l2_voltage_centi_v=int.from_bytes(payload[14:16], "little"),
        l2_current_centi_a=int.from_bytes(payload[18:20], "little"),
        l3_voltage_centi_v=int.from_bytes(payload[20:22], "little"),
        l3_current_centi_a=int.from_bytes(payload[24:26], "little"),
    )


def parse_b5_telemetry(payload: bytes) -> Optional[B5Telemetry]:
    """Parse B5 telemetry payload with empirically determined structure."""
    if len(payload) == RAEDIAN_TELEMETRY_LEN:
        return _parse_b5_telemetry_raedian(payload)

    if len(payload) < ZEEKR_TELEMETRY_LEN:
        return None

    session_energy_centikwh = int.from_bytes(payload[6:8], "little")

    return B5Telemetry(
        state=payload[0],
        port=payload[1],
        charge_order_seq=int.from_bytes(payload[2:6], "little"),
        charge_electricity_centikwh=session_energy_centikwh,
        charge_voltage_centi_v=int.from_bytes(payload[8:10], "little"),
        charge_current_centi_a=int.from_bytes(payload[12:14], "little"),
        charge_duration_seconds=int.from_bytes(payload[14:18], "little"),
        phase_flags=int.from_bytes(payload[10:12], "little"),
        state_repeat=payload[18],
        port_hint=payload[1],
        checksum=payload[20],
        session_energy_kwh_exact=session_energy_centikwh / 100.0,
        temperature_c=payload[20],
    )


def parse_heartbeat_state(
    payload: bytes,
    last_heartbeat_time: float = 0.0,
    previous: Optional[HeartbeatState] = None,
) -> HeartbeatState:
    """Parse heartbeat payload to extract car connection and charging state.

    Some B5 replies carry no plug/charge state at all: the 01 01 01 keep-alive,
    two-byte replies with a status code of 0x80 or higher, and single-byte
    replies. Earlier versions returned a blank HeartbeatState for these, which
    reported the car as unplugged (and ended charging-session tracking) every
    time one arrived, so "Car Connected" and "Charging" flickered off.

    Pass the last parsed state as ``previous`` and these frames keep its
    car_connected / charging / state / port values instead. Without
    ``previous`` the old behaviour (blank state) is unchanged.
    """
    current_time = time.time()
    state_info = HeartbeatState(timestamp=current_time)
    
    # Calculate seconds since last heartbeat
    if last_heartbeat_time > 0:
        state_info.seconds_ago = current_time - last_heartbeat_time

    def carry_forward() -> HeartbeatState:
        """Keep the last known plug/charge state for frames that carry none."""
        if previous is not None:
            state_info.car_connected = previous.car_connected
            state_info.charging = previous.charging
            state_info.state = previous.state
            state_info.port = previous.port
        return state_info

    if len(payload) == 0:
        return carry_forward()
    
    # Log heartbeat state changes (not every heartbeat)
    
    if len(payload) == 2:
        # Two-byte heartbeat format: [status_code][port]
        # Android app (ReadStatusResponse.smali) parses first byte as status code
        status_code = payload[0]
        port = payload[1]
        state_info.port = port
        
        # High-value status codes (0x80+) are NOT standard heartbeat states
        # The Android app does not handle these - they fall through without processing
        # These appear to be data format indicators or query response types
        # We ignore them like the Android app does - no state change
        if status_code >= 0x80:
            # Ignore non-standard formats like the Android app does
            # Don't update any state fields - leave them as default values
            # (Android app also ignores these)
            return carry_forward()
        
        # Use centralized state mapping
        state_mapping = map_heartbeat_status_code(status_code)
        if state_mapping:
            state_info.car_connected = state_mapping.car_connected
            state_info.charging = state_mapping.charging
            state_info.state = state_mapping.state
        else:
            # Other unrecognized low-value codes
            state_info.car_connected = False
            state_info.charging = False
            state_info.state = f"unknown_{status_code:02X}"
            
    elif len(payload) == 3 and payload == b"\x01\x01\x01":
        # Keep-alive pattern: no state information, keep the last known state
        return carry_forward()
        
    elif len(payload) == 8 and map_heartbeat_status_code(payload[2]) is None:
        # End-of-session summary: [state][port][energy u16, 0.01 kWh][runtime u32, s].
        # Captured after a charge stopped: 08 01 1a00 1b010000 = finishing,
        # 0.26 kWh, 283 s (the app reported 0.261 kWh).
        state_info.port = payload[1]
        state_mapping = map_heartbeat_status_code(payload[0])
        if state_mapping:
            state_info.car_connected = state_mapping.car_connected
            state_info.charging = state_mapping.charging
            state_info.state = state_mapping.state
        else:
            state_info.state = f"unknown_{payload[0]:02X}"

    elif len(payload) == 8:
        # B5LimitSnapshot - 8-byte current limit advertisement
        record_type = payload[0]
        port = payload[1]
        state_flag = payload[2]
        limit_amps = int.from_bytes(payload[4:6], "little")
        state_info.port = port
        
        # Use centralized state mapping
        state_mapping = map_heartbeat_status_code(state_flag)
        if state_mapping:
            state_info.car_connected = state_mapping.car_connected
            state_info.charging = state_mapping.charging
            state_info.state = state_mapping.state
        else:
            state_info.car_connected = True
            state_info.charging = False
            state_info.state = f"limit_snapshot_{state_flag:02X}"
        
        # Limit snapshot parsed
        
    elif len(payload) in TELEMETRY_LENGTHS:
        # Full telemetry frame - parse detailed charging data
        telemetry = parse_b5_telemetry(payload)
        if telemetry:
            state_info.port = telemetry.port
            state_info.car_connected = True
            state_info.charging = telemetry.state == 0x06
            state_info.state = "charging" if telemetry.state == 0x06 else f"state_{telemetry.state:02X}"

            # Store telemetry data for detailed charging information
            state_info.telemetry = telemetry
            state_info.temperature_c = telemetry.temperature_c
            # Telemetry data parsed
        else:
            # Fallback to basic parsing if telemetry parsing fails
            state = payload[0]
            port = payload[1]
            state_info.port = port
            state_info.car_connected = True
            state_info.charging = state == 0x06
            state_info.state = "charging" if state == 0x06 else f"state_{state:02X}"
    
    # Handle single byte responses (like 0x45)
    elif len(payload) == 1:
        # Single-byte replies (e.g. 0x45) carry no plug/charge state:
        # keep the last known state rather than reporting "unplugged".
        if previous is None:
            state_info.state = f"single_byte_{payload[0]:02X}"
        return carry_forward()

    # Handle other payload lengths
    else:
        state_info.state = f"unknown_len_{len(payload)}"
        # Unknown heartbeat pattern - log for analysis

        # Try to extract basic state info from first byte if possible
        if len(payload) >= 1:
            state = payload[0]
            # Use centralized state mapping with unknown prefix
            state_mapping = map_heartbeat_status_code(state)
            if state_mapping:
                state_info.car_connected = state_mapping.car_connected
                state_info.charging = state_mapping.charging
                state_info.state = f"unknown_{state_mapping.state}_{state:02X}"
            else:
                state_info.state = f"unknown_{state:02X}"

        if len(payload) >= 2:
            state_info.port = payload[1]

    # Temperature only comes from full telemetry frames (set above). Other B5
    # payloads (limit snapshots, unknown lengths) have no temperature field, so
    # guessing a byte there injects bogus readings.
    return state_info


def parse_power_status(payload: bytes, tail: bytes = b"") -> PowerStatus:
    """Parse power status response (0xE0)."""
    # E0 response structure (from zeekr_dumper_pro.py):
    # - Optional 0x26 selector byte (we skip it in preprocessing)
    # - payload[0] = power_status_code (sequence/status)
    # - payload[1] = max_current_a (if len >= 3)
    # - payload[2] = set_current_a (if len >= 3)
    # - tail[0] = set_current_a (if present, overrides payload[2])
    
    # Combine payload and tail for processing
    full_data = payload + (tail if tail else b"")
    
    if len(full_data) < 1:
        return PowerStatus()
    
    # Skip optional 0x26 selector byte
    if full_data[0] == 0x26:
        full_data = full_data[1:]
    
    if len(full_data) < 1:
        return PowerStatus()
    
    status_code = full_data[0]
    max_current_a = 0
    set_current_a = 0
    
    if len(full_data) >= 3:
        max_current_a = full_data[1]
        # If more than 3 bytes, use the last byte as set_current
        if len(full_data) > 3:
            set_current_a = full_data[-1]
        else:
            set_current_a = full_data[2]
    elif len(full_data) == 2:
        set_current_a = full_data[1]
    
    # Log the raw data for debugging
    # Raw data logged for debugging
    
    return PowerStatus(limit_amps=set_current_a, max_current_capacity=max_current_a, configured_limit_amps=set_current_a)


def parse_home_current_config(payload: bytes, tail: bytes = b"") -> CurrentConfig:
    """Parse the installation config response (0xA9).

    Payload layouts seen on the wire:
      * ``C0 <grid_a>``                      - short selector form
      * ``8E <grid_a> <phase> <earth> <pv> <pv_phase>`` - status byte + 5 fields
      * ``<grid_a> <phase> <earth> <pv> <pv_phase> ...`` - the 5 fields directly
    ``tail[0]``, when present, is the currently configured limit in amps.
    Anything shorter than 2 bytes (or unrecognised and shorter than 6) yields
    an empty CurrentConfig.
    """
    configured_limit = tail[0] if tail else None
    home_cfg_hex = payload.hex()

    def full(fields: bytes) -> CurrentConfig:
        grid, phase, earthing, solar_pv, solar_phase = fields[:5]
        return CurrentConfig(
            max_current_capacity_a=grid,
            present_current_limit_a=configured_limit,
            grid_capacity_a=grid,
            home_cfg_hex=home_cfg_hex,
            grid_phase=phase,
            earthing_sys=earthing,
            solar_pv=solar_pv,
            solar_phase=solar_phase,
        )

    def grid_only(grid: int) -> CurrentConfig:
        return CurrentConfig(
            max_current_capacity_a=grid,
            present_current_limit_a=configured_limit,
            grid_capacity_a=grid,
            home_cfg_hex=home_cfg_hex,
        )

    if len(payload) >= 2 and payload[0] == 0xC0:
        return grid_only(payload[1])
    if len(payload) >= 2 and payload[0] == 0x8E:
        return full(payload[1:]) if len(payload) >= 6 else grid_only(payload[1])
    if len(payload) >= 6:
        return full(payload)
    return CurrentConfig()


def parse_tlv_response(payload: bytes) -> Dict[str, Any]:
    """Parse TLV (Type-Length-Value) response."""
    result = {}
    i = 0
    
    # Log the raw payload for debugging
    
    # Handle single-byte responses (might be status codes)
    if len(payload) == 1:
        result["status_byte"] = payload[0]
        return result
    
    # First, try to parse as JSON if it looks like JSON
    try:
        if payload.startswith(b'{') or b'"' in payload:
            # Use robust JSON extraction similar to zeekr_dumper_pro.py
            json_str = _extract_json_from_payload(payload)
            if json_str:
                import json
                parsed_json = json.loads(json_str)
                result.update(parsed_json)
                return result
    except Exception as e:
        pass
    
    # Fall back to TLV parsing
    while i < len(payload):
        if i + 2 > len(payload):
            break
            
        tag = payload[i]
        length = payload[i + 1]
        i += 2
        
        if i + length > len(payload):
            break
            
        value = payload[i:i + length]
        i += length
        
        # Try to decode as ASCII if all bytes are printable
        if all(32 <= b <= 126 for b in value):
            ascii_value = value.decode("ascii", errors="ignore")
            
            # Map known field tags to meaningful names
            field_name = _get_field_name(tag, ascii_value)
            result[field_name] = ascii_value
        else:
            # Try to decode as integer for known numeric fields
            if tag == 0x88 and len(value) <= 4:  # max current capacity
                int_value = int.from_bytes(value, "little")
                result["max_current_capacity_a"] = int_value
            elif tag == 0xDD and len(value) <= 4:  # present current limit
                int_value = int.from_bytes(value, "little")
                result["present_current_limit_a"] = int_value
            else:
                result[f"field_{tag:02X}_hex"] = value.hex()
    
    return result


def _extract_json_from_payload(payload: bytes) -> str | None:
    """
    Robust JSON slicer from payload.
    - Decodes payload as UTF-8 (ignore errors).
    - Finds the first '{' and then walks forward to the last balanced '}'.
    - If braces are unbalanced, falls back to slicing up to the last '}' present.
    """
    try:
        s = payload.decode('utf-8', errors='ignore')
    except Exception:
        s = ''.join(chr(x) if 32 <= x <= 126 else ' ' for x in payload)
    
    # Quick exit
    if '{' not in s or '}' not in s:
        return None
    
    # Find first '{'
    start = s.find('{')
    if start == -1:
        return None
    
    # Walk to balanced end
    depth = 0
    end_idx = -1
    for i in range(start, len(s)):
        ch = s[i]
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                end_idx = i
                break
    
    if end_idx == -1:
        # Fallback: use last '}' if any
        last = s.rfind('}')
        if last > start:
            candidate = s[start:last+1]
        else:
            return None
    else:
        candidate = s[start:end_idx+1]
    
    # Sanity-check JSON
    candidate_stripped = candidate.strip()
    if candidate_stripped:
        try:
            import json
            json.loads(candidate_stripped)
            return candidate_stripped
        except Exception:
            # Return raw slice anyway; caller may want partials
            return candidate_stripped
    
    return None


def _get_field_name(tag: int, value: str) -> str:
    """Map TLV tag to meaningful field name based on known patterns."""
    # Common field mappings based on your data
    field_mappings = {
        0x01: "serial_number",
        0x02: "model",
        0x03: "manufacturer", 
        0x04: "firmware_version",
        0x05: "hardware_version",
        0x06: "production_date",
        0x07: "rated_charging_current_a",
        0x08: "rated_power_w",
        0x09: "c_board_software_version",
        0x0A: "device_type",
        0x0B: "mac_address",
        0x0C: "ip_address",
    }
    
    # Check if the value matches known patterns
    if "V" in value and "." in value and len(value) < 20:
        return "software_version"
    elif "20" in value and "-" in value and len(value) > 8:
        return "production_date"
    elif value.isdigit() and int(value) > 10 and int(value) < 100:
        return "rated_charging_current_a"
    elif value.isdigit() and int(value) > 1000:
        return "rated_power_w"
    elif tag in field_mappings:
        return field_mappings[tag]
    else:
        return f"field_{tag:02X}"


def cmd_get_protection_info(token: bytes) -> bytes:
    """C4 protection info query V1 plaintext."""
    return pack_frame_request(0xC4, token)


# ============== Config / status query responses ==============

# Per-opcode renames applied to the JSON keys the charger reports
CONFIG_JSON_FIELD_MAPS: Dict[int, Dict[str, str]] = {
    0xC1: {  # basic info
        "rated_power": "rated_power_w",
        "rate_charging_current": "rated_charging_current_a",
        "number_of_socket_outlets": "num_socket_outlets",
    },
    0xC2: {  # employ info
        "rate_charging_current": "rated_charging_current_a",
        "number_of_socket_outlets": "num_socket_outlets",
    },
}


def parse_config_json(opcode: int, data: bytes) -> Dict[str, Any]:
    """Parse a 0xC1-0xC9 configuration response (a few header bytes, then JSON).

    The charger encodes values as ``[type_code, value]``; these are flattened to
    ``value``. If no JSON can be decoded, ``{"raw_hex": ...}`` is returned.
    """
    json_start = data.find(b"{")
    if json_start == -1:
        return {"raw_hex": data.hex()}

    try:
        json_data = json.loads(data[json_start:].decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {"raw_hex": data.hex()}

    renames = CONFIG_JSON_FIELD_MAPS.get(opcode, {})
    result: Dict[str, Any] = {}
    for key, val in json_data.items():
        if isinstance(val, list) and len(val) == 2:
            val = val[1]
        result[renames.get(key, key)] = val
    return result


_WIFI_VALID_FORMATS = (0x01, 0x02, 0x68)
_PASSWORD_PADDING = bytes(range(0x10)).decode("latin-1")


def parse_wifi_status(data: bytes) -> Dict[str, Any]:
    """Parse the 0xE4 WiFi response (binary, not JSON).

    Layout: ``[type][format][ssid]\n[password]``. Zeekr firmware sends
    ``C0/8E 02 ...``; Raedian sends only the format byte (``02 ssid 0A pwd 03``),
    so the format is accepted in either of the first two bytes.

    Note: 0xE4 echoes the stored WiFi *config* (SSID/password/format), not the
    live link state. A valid format byte only means a well-formed config blob is
    present - it does NOT mean the radio is on or associated to an AP. Earlier
    versions set ``wifi_status = "Connected"`` here, which produced a false
    positive on chargers that still hold a factory config while WiFi is disabled.
    Real connectivity is derived from the 0xD3 network status (``result_detail``)
    and the ``wifi_function_enable`` flag in the 0xC7 config.
    """
    if len(data) < 2:
        return {}

    first, second = data[0], data[1]
    result: Dict[str, Any] = {
        "wifi_flag_hex": data[:2].hex(),
        "wifi_response_type": f"0x{first:02X}",
        "wifi_data_format": second,
    }
    if len(data) > 2:
        result["wifi_extra_hex"] = data[2:].hex()

    if second in _WIFI_VALID_FORMATS or first in _WIFI_VALID_FORMATS:
        result["wifi_config_valid"] = True
    else:
        result["wifi_config_valid"] = False
        result["wifi_config_format_error"] = (
            f"Unknown data format: 0x{second:02X} (expected 0x01, 0x02, or 0x68)"
        )

    text = data[1:].decode("utf-8", errors="ignore")
    if "\n" in text:
        ssid, pwd = text.split("\n", 1)
        pwd = pwd.rstrip(_PASSWORD_PADDING)
        if ssid:
            result["ssid"] = ssid
        if pwd:
            result["password"] = pwd
    elif text:
        result["ssid_or_value"] = text
    return result


NETWORK_ERROR_DESCRIPTIONS = {
    0x200: "Success",
    0x400: "Client Problem",
    0x500: "Server Problem",
    0x1401: "DHCP Startup Failed, WiFi Startup Failed",
    0x1502: "IP Setup Failed",
    0x5023: "Unknown WiFi Error, Startup Failed",
    0x1005: "SSID Invalid, Startup Failed",
    0x1006: "Password Invalid, Startup Failed",
    0x1001: "WiFi Module Not Found",
    0x1002: "WiFi Module Not Supported, WiFi Startup Failed",
    0x1003: "WiFi Hardware Switch Not On, Startup Failed",
}


def parse_network_status(data: bytes) -> Dict[str, Any]:
    """Parse the 0xD3 network status response (little-endian u16, u16, u32)."""
    result: Dict[str, Any] = {}
    if len(data) >= 2:
        result["network_result"] = int.from_bytes(data[0:2], "little")
    if len(data) >= 4:
        result["networking_mode"] = int.from_bytes(data[2:4], "little")
    if len(data) >= 8:
        detail = int.from_bytes(data[4:8], "little")
        result["result_detail"] = detail
        result["result_detail_desc"] = NETWORK_ERROR_DESCRIPTIONS.get(
            detail, f"Unknown Error (0x{detail:04X})"
        )
    return result
