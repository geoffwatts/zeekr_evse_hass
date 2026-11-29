"""Tests for the Nora-gated framing and the reply flush.

Zeekr Nora firmware (captured on serial EC140F3A, software V1.1.0) ignores
requests with an empty payload and holds each reply until the next frame starts
arriving. The integration detects the model from the 0xC1 reply and only then
switches to app-style framing plus a heartbeat "flush" after each request.

STANDARD_FRAMES were generated from the v0.0.5 release: other models must keep
getting exactly these bytes. NORA_FRAMES are the frames confirmed working on
the Nora (start/stop as first fixed by hand, sensors once the rest followed).
"""

import asyncio
import importlib
import shutil
import sys
import tempfile
import time
import types
from pathlib import Path

import pytest

LIB = Path(__file__).resolve().parents[1] / "custom_components" / "zeekr_charger" / "lib"
TOKEN = bytes.fromhex("0102030405060708")


def _load_lib():
    """Import protocol + ble_client as a package, with HA/bleak stubbed."""
    for name in ("bleak", "bleak.backends", "bleak.backends.device", "bleak_retry_connector",
                 "homeassistant", "homeassistant.components", "homeassistant.core"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["bleak"].BleakClient = getattr(sys.modules["bleak"], "BleakClient", object)
    sys.modules["bleak.backends.device"].BLEDevice = getattr(sys.modules["bleak.backends.device"], "BLEDevice", object)
    sys.modules["bleak_retry_connector"].establish_connection = getattr(
        sys.modules["bleak_retry_connector"], "establish_connection", None)
    comps = sys.modules["homeassistant.components"]
    if not hasattr(comps, "bluetooth"):
        comps.bluetooth = types.SimpleNamespace()
    sys.modules["homeassistant.core"].HomeAssistant = getattr(sys.modules["homeassistant.core"], "HomeAssistant", object)
    tmp = Path(tempfile.mkdtemp())
    pkg = tmp / "zeekr_nora_test_lib"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    for f in ("protocol.py", "ble_client.py"):
        shutil.copy(LIB / f, pkg / f)
    sys.path.insert(0, str(tmp))
    return (importlib.import_module("zeekr_nora_test_lib.protocol"),
            importlib.import_module("zeekr_nora_test_lib.ble_client"))


P, B = _load_lib()

BUILDERS = {
    "heartbeat": lambda: P.cmd_heartbeat(TOKEN),
    "power": lambda: P.cmd_query_power_percent(TOKEN),
    "home": lambda: P.cmd_query_home_current(TOKEN),
    "limit": lambda: P.cmd_set_current_limit(TOKEN, 1, 16),
    "start": lambda: P.cmd_auth_charge(TOKEN),
    "stop": lambda: P.cmd_stop_charge(TOKEN),
    "basic": lambda: P.cmd_get_basic_info(TOKEN),
    "e6": lambda: P.pack_frame_request(0xE6, TOKEN, b""),
    "c1q": lambda: P.pack_frame_request(0xC1, TOKEN, b"\x01"),
    "b3": lambda: P.pack_frame_request(0xB3, TOKEN, b"\x00"),
}

STANDARD_FRAMES = {
    "heartbeat": "feb50000000000430102030405060708",
    "power": "fee00000000000160102030405060708",
    "home": "fea900000000005f0102030405060708",
    "limit": "fec000000200002501020304050607080110",
    "start": "feb40000000000420102030405060708",
    "stop": "feb60000000000400102030405060708",
    "basic": "fec10000000000370102030405060708",
    "e6": "fee60000000000100102030405060708",
    "c1q": "fec1000001000037010203040506070801",
    "b3": "feb3000001000044010203040506070800",
}

NORA_FRAMES = {
    "heartbeat": "feb5001b01000159010203040506070801",
    "power": "fee0001b0100010c010203040506070801",
    "home": "fea9001b01000145010203040506070801",
    "limit": "fec0001b0200013f01020304050607080110",
    "start": "feb4001b01000158010203040506070801",
    "stop": "feb6001b0100015b010203040506070800",
    "basic": "fec1001b0100012d010203040506070801",
    "e6": "fee6001b0100010a010203040506070801",
    "c1q": "fec1001b0100012d010203040506070801",
    "b3": "feb3001b0100015e010203040506070800",
}


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_standard_frames_unchanged_from_release(name):
    assert BUILDERS[name]().hex() == STANDARD_FRAMES[name]


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_nora_framing_matches_working_frames(name):
    assert P.apply_nora_framing(BUILDERS[name]()).hex() == NORA_FRAMES[name]


def test_identity_frame_never_rewritten():
    frame = P.build_identity_frame("EC140F3A", 1)
    assert P.apply_nora_framing(frame) == frame


@pytest.mark.parametrize("model,expected", [
    ("Nora", True), (" nora ", True), ("Neo", False), ("Raedian Neo", False), (None, False), ("", False)])
def test_model_detection(model, expected):
    assert P.is_nora_model(model) is expected


# ---------- simulated chargers ----------

def _reply(op, payload, tail=b""):
    f = bytearray([0xAA, op]) + P.build_header(len(payload)) + b"\x00" + TOKEN + payload
    f[7] = P._compute_checksum(bytes(f[:7]), TOKEN, payload)
    return bytes(f) + tail


def _replies(model):
    return {
        0xC1: _reply(0xC1, b"\x01" + ('{"model_number": [17, "%s"]}' % model).encode()),
        0xA9: _reply(0xA9, bytes([0x8E, 32, 1, 1, 0, 0]), b"\x20"),
        0xB5: _reply(0xB5, bytes([0x01, 0x01])),
    }


class FakeCharger:
    """Parses written frames; `nora=True` mimics the Nora quirks."""

    is_connected = True

    def __init__(self, client, model, nora):
        self.client, self.nora, self.replies = client, nora, _replies(model)
        self.buf, self.held, self.frames = bytearray(), [], []

    def _emit(self, frame):
        asyncio.get_running_loop().call_later(0.01, self.client._notification_handler, 0, bytearray(frame))

    async def write_gatt_char(self, uuid, chunk, response=False):
        if self.nora and chunk[:1] == b"\xfe" and self.held:
            self._emit(self.held.pop(0))  # each new frame releases the oldest held reply
        self.buf += chunk
        while len(self.buf) >= 16:
            n = 16 + (self.buf[4] | self.buf[5] << 8)
            if len(self.buf) < n:
                break
            frame = bytes(self.buf[:n]); del self.buf[:n]
            self.frames.append(frame)
            op, payload = frame[1], frame[16:]
            if self.nora and not payload:
                continue  # Nora ignores empty-payload requests
            r = self.replies.get(op)
            if r is None:
                continue
            if op == 0xA9:  # number each A9 reply so stale ones can be spotted
                self.a9_count = getattr(self, "a9_count", 0) + 1
                r = _reply(0xA9, bytes([0x8E, 32, 1, 1, 0, self.a9_count]), b"\x20")
            if self.nora:
                self.held.append(r)
            else:
                self._emit(r)


def _client(model, nora):
    c = B.ZeekrBleClient.__new__(B.ZeekrBleClient)
    state = dict(_frame_buffer={}, _pending_responses={}, _last_heartbeat_state=P.HeartbeatState(),
                 _last_telemetry=None, _last_telemetry_time=None, _heartbeat_count=0, _last_heartbeat_time=0.0,
                 _charging_session_start=None, _session_energy_offset_kwh=None, _last_power_status=None,
                 _connected=True, _should_reconnect=False, _token=TOKEN, _notification_callbacks=[],
                 _early_replies={}, _last_sent={}, _nora_framing=False, _detecting_model=True, model=None)
    for k, v in state.items():
        setattr(c, k, v)
    c._send_lock = asyncio.Lock()
    c._client = FakeCharger(c, model, nora)
    return c


async def _session(c):
    await c._detect_framing()
    sent_before = len(c._client.frames)
    t = time.monotonic()
    await c._send_frame(P.cmd_query_home_current(TOKEN))
    a9 = await c._wait_for_response(0xA9, timeout=1.0)
    elapsed = time.monotonic() - t
    for _ in range(2):
        await c.send_heartbeat()
        await asyncio.sleep(0.05)
    return a9, elapsed, c._client.frames[sent_before:]


def test_nora_session_gets_replies():
    c = _client("Nora", nora=True)
    a9, elapsed, frames = asyncio.run(_session(c))
    assert c._nora_framing and c.model == "Nora"
    assert a9 is not None and elapsed < 0.5
    assert c._last_heartbeat_state.car_connected
    assert all(f[3] == 0x1B for f in frames)
    # every request carries a payload; the only empty frames are B5 flushes
    assert all(len(f) > 16 or f[1] == 0xB5 for f in frames)
    assert any(len(f) == 16 for f in frames)  # flushes were sent


def test_standard_session_sends_release_frames_only():
    c = _client("Neo", nora=False)
    a9, elapsed, frames = asyncio.run(_session(c))
    assert not c._nora_framing and c.model == "Neo"
    assert a9 is not None
    # after detection: exactly the request + two heartbeats, no flush frames
    assert [f.hex() for f in frames] == [STANDARD_FRAMES["home"].replace("0102030405060708", TOKEN.hex())] + \
        [P.cmd_heartbeat(TOKEN).hex()] * 2


def test_nora_recovers_from_reply_backlog():
    """If the charger ends up holding extra replies (seen live: C4/C7 timed out
    behind held heartbeat replies), queries must recover within a cycle or two.

    That only happens if the flush frame itself gets no reply, so every
    request + flush pair releases more replies than it adds.
    """
    c = _client("Nora", nora=True)

    async def run():
        await c._detect_framing()
        c._client.held.extend([_replies("Nora")[0xB5]] * 2)  # stray backlog
        fresh = []
        for _ in range(4):
            await c._send_frame(P.cmd_query_home_current(TOKEN))
            r = await c._wait_for_response(0xA9, timeout=0.3)
            payload = r[0] if isinstance(r, tuple) else r
            # fresh = the reply to *this* request (numbered by the fake charger)
            fresh.append(payload is not None and payload[5] == c._client.a9_count)
        return fresh

    fresh = asyncio.run(run())
    assert fresh[-2:] == [True, True], fresh
