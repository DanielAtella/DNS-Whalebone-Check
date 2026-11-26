"""Adaptadores de sondagem on-device e alcancabilidade DNS."""

from .dns_reachability import OnDeviceDnsReachabilityProber
from .on_device_prober import OnDeviceEndpointProber

__all__ = [
    "OnDeviceDnsReachabilityProber",
    "OnDeviceEndpointProber",
]
