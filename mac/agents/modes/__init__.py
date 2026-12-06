from mac.agents.modes.dataset import DatasetMode
from mac.agents.modes.file import FileMode
from mac.agents.modes.log import LogMode
from mac.agents.modes.netflow import NetFlowMode
from mac.agents.modes.ti import ThreatIntelMode

MODES = {
    "log": LogMode,
    "ti": ThreatIntelMode,
    "file": FileMode,
    "netflow": NetFlowMode,
    "dataset": DatasetMode,
}

__all__ = [
    "MODES",
    "LogMode",
    "ThreatIntelMode",
    "FileMode",
    "NetFlowMode",
    "DatasetMode",
]
