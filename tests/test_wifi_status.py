"""Regression tests for the WiFi Status sensor.

The 0xE4 response is a config echo, not a link state. A charger can hold a valid
factory WiFi config while its radio is disabled, and earlier versions reported
that as "Connected". These tests lock in the corrected behaviour: the
0xC7 ``wifi_function_enable`` flag is authoritative, and a disabled module never
reads as connected regardless of any stale config or network blob.

The sensor module imports Home Assistant, so a minimal subset of HA modules is
stubbed before import (the same approach as tests/sensor_snapshot.py). No test
in this suite imports the real Home Assistant, so the stubs are process-safe.
"""
import enum
import importlib
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _mod(name, **attrs):
    m = types.ModuleType(name)
    m.__dict__.update(attrs)
    sys.modules[name] = m
    return m


def _strenum(name, names):
    return enum.Enum(name, {n: n for n in names})


def _units(name, **kw):
    return type(name, (), kw)


class _CoordinatorEntity:
    def __init__(self, coordinator):
        self.coordinator = coordinator

    def __class_getitem__(cls, item):
        return cls


class _SensorEntity:
    pass


import dataclasses  # noqa: E402


@dataclasses.dataclass(frozen=True, kw_only=True)
class _SensorEntityDescription:
    key: str
    name: object = None
    icon: object = None
    device_class: object = None
    native_unit_of_measurement: object = None
    state_class: object = None
    entity_category: object = None


_SDC = _strenum("SDC", ["CURRENT", "VOLTAGE", "POWER", "ENERGY", "DATE", "DURATION", "TEMPERATURE"])
_SSC = _strenum("SSC", ["MEASUREMENT", "TOTAL_INCREASING"])

_mod("homeassistant")
_mod("homeassistant.components")
_mod("homeassistant.components.sensor", SensorDeviceClass=_SDC, SensorEntity=_SensorEntity,
     SensorStateClass=_SSC, SensorEntityDescription=_SensorEntityDescription)
_mod("homeassistant.config_entries", ConfigEntry=object)
_mod("homeassistant.const",
     UnitOfElectricCurrent=_units("A", AMPERE="A"), UnitOfElectricPotential=_units("V", VOLT="V"),
     UnitOfEnergy=_units("E", KILO_WATT_HOUR="kWh"), UnitOfPower=_units("P", WATT="W", KILO_WATT="kW"),
     Platform=_strenum("Platform", ["SENSOR", "BINARY_SENSOR", "SWITCH", "NUMBER", "BUTTON"]),
     UnitOfTemperature=_units("T", CELSIUS="C"), UnitOfTime=_units("Ti", SECONDS="s"))
_mod("homeassistant.core", HomeAssistant=object, callback=lambda f: f)
_mod("homeassistant.helpers")
_mod("homeassistant.helpers.entity_platform", AddEntitiesCallback=object)
_mod("homeassistant.helpers.update_coordinator", CoordinatorEntity=_CoordinatorEntity)
_mod("homeassistant.helpers.entity", EntityCategory=_strenum("EC", ["DIAGNOSTIC", "CONFIG"]))
_mod("homeassistant.helpers.device_registry", DeviceInfo=dict)
_mod("homeassistant.helpers.typing", ConfigType=dict)
_mod("homeassistant.exceptions", ConfigEntryNotReady=Exception)

sys.path.insert(0, str(ROOT))
sensor = importlib.import_module("custom_components.zeekr_charger.sensor")


class _Coord:
    def __init__(self, data):
        self.data = data


def _wifi_status(data):
    # Build the sensor without running the HA-dependent base __init__.
    entity = object.__new__(sensor.ZeekrChargerWifiStatusSensor)
    entity.coordinator = _Coord(data)
    return entity.native_value


def test_disabled_module_never_reads_connected():
    # The exact bug: WiFi off at the module, but a valid factory config echo and
    # even a stale "Success" network result are still present. Must be Disabled.
    data = {
        "wifi_config": {"wifi_function_enable": 0},
        "wifi_status": {"ssid": "wifitest001", "wifi_config_valid": True, "result_detail": 0x200},
    }
    assert _wifi_status(data) == "Disabled"


def test_enabled_and_connected_reads_success():
    data = {
        "wifi_config": {"wifi_function_enable": 1},
        "wifi_status": {"result_detail": 0x200},
    }
    assert _wifi_status(data) == "Success"


def test_enabled_but_module_missing_reads_error():
    data = {
        "wifi_config": {"wifi_function_enable": 1},
        "wifi_status": {"result_detail": 0x1001},
    }
    assert _wifi_status(data) == "WiFi Module Not Found"


def test_enabled_without_network_detail_reads_enabled():
    data = {"wifi_config": {"wifi_function_enable": 1}, "wifi_status": {}}
    assert _wifi_status(data) == "Enabled"


def test_no_data_reads_unknown():
    assert _wifi_status({"wifi_config": {}, "wifi_status": {}}) == "Unknown"
