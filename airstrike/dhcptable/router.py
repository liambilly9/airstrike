"""Router communication abstraction for DHCP lease retrieval.

Defines the base interface for router-specific providers.
"""

import abc
from dataclasses import dataclass
from typing import List, Optional
from enum import Enum


class RouterAuthType(Enum):
    """Supported authentication types."""
    NONE = "none"
    BASIC = "basic"
    FORM = "form"
    COOKIE = "cookie"
    TOKEN = "token"


@dataclass
class RouterCredentials:
    """Router authentication credentials."""
    username: str = ""
    password: str = ""
    auth_type: RouterAuthType = RouterAuthType.FORM
    extra: dict = None

    def __post_init__(self):
        if self.extra is None:
            self.extra = {}


@dataclass
class DhcpLease:
    """Normalized DHCP lease record."""
    ip_address: str
    mac_address: str
    hostname: str = ""
    device_type: str = ""  # Router's original device type string (e.g., "android 11-dhcp")
    connection_type: str = ""  # "Wi-Fi", "Ethernet", or ""
    status: str = ""  # "Online", "Offline", or ""
    lease_time_remaining: str = ""  # e.g., "23h 45m", "Expired"
    expires_at: str = ""  # ISO timestamp if available
    vendor_class_id: str = ""  # DHCP Option 60
    client_id: str = ""  # DHCP Option 61
    manufacturer: str = ""  # Manufacturer from live probing (DIAL/UPnP), overrides OUI
    source: str = "router"  # "router", "passive", "manual"

    def to_dict(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "hostname": self.hostname,
            "device_type": self.device_type,
            "connection_type": self.connection_type,
            "status": self.status,
            "lease_time_remaining": self.lease_time_remaining,
            "expires_at": self.expires_at,
            "vendor_class_id": self.vendor_class_id,
            "client_id": self.client_id,
            "source": self.source,
        }


class RouterProvider(abc.ABC):
    """Abstract base class for router-specific DHCP lease retrieval."""

    def __init__(self, gateway_ip: str, credentials: Optional[RouterCredentials] = None):
        self.gateway_ip = gateway_ip
        self.credentials = credentials or RouterCredentials()
        self.session = None

    @abc.abstractmethod
    def authenticate(self) -> tuple[bool, str]:
        """Authenticate with the router.
        
        Returns:
            (success, error_message)
        """
        pass

    @abc.abstractmethod
    def get_dhcp_leases(self) -> tuple[List[DhcpLease], str]:
        """Retrieve DHCP lease table from router.
        
        Returns:
            (list_of_leases, error_message)
        """
        pass

    @abc.abstractmethod
    def get_router_info(self) -> dict:
        """Get basic router information (model, firmware, etc.)."""
        pass

    def close(self) -> None:
        """Clean up resources."""
        if self.session:
            try:
                self.session.close()
            except Exception:
                pass


class RouterProviderFactory:
    """Factory for creating router providers based on detected model."""

    _providers = {}

    @classmethod
    def register(cls, model_identifier: str, provider_class):
        """Register a provider class for a model identifier."""
        cls._providers[model_identifier.lower()] = provider_class

    @classmethod
    def create(cls, gateway_ip: str, credentials: Optional[RouterCredentials] = None) -> Optional[RouterProvider]:
        """Create a provider by detecting the router model."""
        # Try to detect router model first
        model = cls._detect_model(gateway_ip)
        if model:
            for identifier, provider_class in cls._providers.items():
                if identifier in model.lower():
                    return provider_class(gateway_ip, credentials)
        
        # Fallback: try generic Huawei provider for HG8546M-like devices
        from airstrike.dhcptable.providers.huawei import HuaweiHG8546MProvider
        return HuaweiHG8546MProvider(gateway_ip, credentials)

    @classmethod
    def _detect_model(cls, gateway_ip: str) -> str:
        """Attempt to detect router model via HTTP headers or banner."""
        import requests
        try:
            resp = requests.get(f"http://{gateway_ip}/", timeout=5, allow_redirects=False)
            server = resp.headers.get('Server', '')
            title = ''
            if 'html' in resp.headers.get('Content-Type', ''):
                # Extract title from HTML
                import re
                match = re.search(r'<title[^>]*>([^<]+)</title>', resp.text, re.IGNORECASE)
                if match:
                    title = match.group(1)
            return f"{server} {title}".strip()
        except Exception:
            pass
        return ""


# Register known providers
from airstrike.dhcptable.providers.huawei import HuaweiHG8546MProvider
RouterProviderFactory.register("huawei", HuaweiHG8546MProvider)
RouterProviderFactory.register("hg8546m", HuaweiHG8546MProvider)
RouterProviderFactory.register("hg8546", HuaweiHG8546MProvider)