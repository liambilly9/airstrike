"""Managed-mode host discovery for dhcptable.

Discovers live hosts on the local network without switching to monitor mode.
Uses ARP table, arp-scan, mDNS, SSDP, ping sweep, plus active enrichment:
DIAL/Chromecast probing, UPnP description fetch, router HTTP identification,
NetBIOS and reverse DNS.
"""

import subprocess
import re
import logging
import socket
import time
import ipaddress
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from airstrike.dhcptable.router import DhcpLease
from airstrike.core.oui_lookup import get_oui_lookup

logger = logging.getLogger(__name__)

# mDNS service type -> human readable device type
SERVICE_TYPE_MAP = {
    "_googlecast._tcp": "Cast Device (Android TV/Chromecast)",
    "_androidtvremote2._tcp": "Android TV",
    "_airplay._tcp": "Apple AirPlay Device",
    "_raop._tcp": "Apple Audio Device",
    "_companion-link._tcp": "Apple Device",
    "_rdlink._tcp": "Apple Device",
    "_ipp._tcp": "Printer",
    "_ipps._tcp": "Printer",
    "_printer._tcp": "Printer",
    "_pdl-datastream._tcp": "Printer",
    "_ssh._tcp": "Computer (SSH)",
    "_sftp-ssh._tcp": "Computer (SFTP)",
    "_smb._tcp": "Computer (SMB)",
    "_afpovertcp._tcp": "Computer (AFP)",
    "_adisk._tcp": "Computer (File Share)",
    "_workstation._tcp": "Computer",
    "_http._tcp": "Web Server",
    "_https._tcp": "Web Server",
    "_hap._tcp": "HomeKit Device",
    "_spotify-connect._tcp": "Spotify Connect Device",
    "_esphomelib._tcp": "ESP (IoT) Device",
    "_nest-remote._tcp": "Nest Device",
}

# Vendor detection patterns for router HTTP pages: (vendor, page_pattern, model_pattern)
ROUTER_VENDOR_PATTERNS = [
    ("Huawei", r"huawei|echolife", r"(HG\d{2,4}\w*|EchoLife[\w-]*|OptiXstar[\w-]*)"),
    ("ZTE", r"\bzte\b", r"(ZXHN[\w-]*|F\d{3}[\w-]*)"),
    ("TP-Link", r"tp-?link", r"(TL-[\w-]+|Archer[\w -]*|Deco[\w -]*)"),
    ("D-Link", r"d-?link", r"(DIR-[\w-]+|DSL-[\w-]+)"),
    ("Netgear", r"netgear", r"(RAX[\w-]*|R\d{4}|WNR[\w-]+|WNDR[\w-]+)"),
    ("ASUS", r"asus", r"(RT-[\w-]+|ZenWiFi[\w -]*)"),
    ("Linksys", r"linksys", r"(EA\d{4}|WRT[\w-]+)"),
    ("Xiaomi", r"xiaomi|miwifi", r"(MiRouter[\w-]*|R\d{2}[A-Z]?[\w-]*)"),
    ("Fritz!Box", r"fritz", r"(FRITZ!Box[\w -]*)"),
    ("Vodafone", r"vodafone", r"(Vodafone[\w -]*)"),
    ("Arris", r"arris", r"(TG\d{4}|SBG[\w-]+)"),
    ("Technicolor", r"technicolor|thomson", r"(TG\d{3}|TC\d{4})"),
    ("Sagemcom", r"sagemcom", r"(Fast\d{4})"),
    ("Ubiquiti", r"ubiquiti|unifi", r"(UniFi[\w -]*)"),
]


@dataclass
class DiscoveredHost:
    """Host discovered via managed-mode methods."""
    ip_address: str
    mac_address: str = ""
    hostname: str = ""
    manufacturer: str = ""
    device_type: str = ""
    connection_type: str = ""
    status: str = "Online"
    lease_info: str = "Discovered via network scan"
    source: str = "network_scan"
    discovery_methods: List[str] = field(default_factory=list)
    mdns_services: List[str] = field(default_factory=list)
    upnp_location: str = ""


class ManagedModeHostDiscovery:
    """Discovers hosts on the local network while staying in managed mode."""

    def __init__(self, interface: str, gateway_ip: str, local_ip: str, netmask: str):
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.local_ip = local_ip
        self.netmask = netmask
        self.oui_lookup = get_oui_lookup()
        self.network_cidr = self._calculate_cidr(local_ip, netmask)
        self.router_identity: Dict[str, str] = {}

    def _get_interface_mac(self) -> str:
        """Get the MAC address of the local interface."""
        try:
            output = subprocess.run(
                ["ip", "link", "show", self.interface],
                capture_output=True, text=True, timeout=2
            ).stdout
            match = re.search(r'link/ether\s+([0-9a-f:]+)', output)
            if match:
                return match.group(1).upper()
        except Exception:
            pass
        return ""

    def _calculate_cidr(self, ip: str, netmask: str) -> str:
        """Calculate CIDR notation from IP and netmask."""
        ip_parts = [int(x) for x in ip.split('.')]
        mask_parts = [int(x) for x in netmask.split('.')]
        cidr = sum(bin(m).count('1') for m in mask_parts)
        network_parts = [str(ip_parts[i] & mask_parts[i]) for i in range(4)]
        return f"{'.'.join(network_parts)}/{cidr}"

    @staticmethod
    def _is_uuid_like(name: str) -> bool:
        """Detect UUID-style placeholder hostnames (Chromecast device IDs)."""
        if not name:
            return False
        name = name.rstrip('.')
        if re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-'
                        r'[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', name):
            return True
        if re.fullmatch(r'[0-9a-fA-F]{32}', name):
            return True
        return False

    @staticmethod
    def _clean_service_name(name: str) -> str:
        """Clean an mDNS service name: strip device-ID suffixes and .local."""
        name = name.replace('.local', '').strip()
        name = re.sub(r'-[0-9a-fA-F]{32}$', '', name)  # Chromecast id suffix
        name = re.sub(r'-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}.*$', '', name)  # uuid suffix
        return name

    def _better_hostname(self, current: str, new: str) -> str:
        """Pick the better hostname: friendly names beat UUID placeholders."""
        if not new:
            return current
        if not current:
            return new
        if self._is_uuid_like(current) and not self._is_uuid_like(new):
            return new
        return current

    def discover(self, quick: bool = False, on_update=None) -> List[DiscoveredHost]:
        """Run all discovery methods, enrich, and merge results.

        Args:
            quick: Skip slow enrichment methods.
            on_update: Optional callback invoked as hosts are discovered:
                on_update(leases: List[DhcpLease], phase: str).
        """
        all_hosts: Dict[str, DiscoveredHost] = {}

        def notify(phase: str = "") -> None:
            if on_update:
                hosts_sorted = sorted(
                    all_hosts.values(),
                    key=lambda h: tuple(int(x) for x in h.ip_address.split('.')))
                try:
                    on_update(self.to_dhcp_leases(hosts_sorted), phase)
                except Exception:
                    logger.debug("on_update callback failed", exc_info=True)

        # Method 1: System ARP table (instant, no packets sent)
        for h in self._get_arp_table():
            all_hosts[h.ip_address] = h

        # Always include gateway and self
        if self.gateway_ip not in all_hosts:
            all_hosts[self.gateway_ip] = DiscoveredHost(
                ip_address=self.gateway_ip,
                device_type="Router/Gateway",
                lease_info="Default gateway",
                discovery_methods=["gateway"],
            )
        if self.local_ip not in all_hosts:
            local_mac = self._get_interface_mac()
            local_name = socket.gethostname() or "localhost"
            all_hosts[self.local_ip] = DiscoveredHost(
                ip_address=self.local_ip,
                mac_address=local_mac,
                hostname=f"{local_name} (this host)",
                device_type="Local Machine",
                lease_info="Local interface",
                discovery_methods=["local"],
            )
        notify("ARP table")

        # Method 2: arp-scan (active ARP probing) - always run, it's fast
        for h in self._arp_scan():
            if h.ip_address in all_hosts:
                self._merge_host(all_hosts[h.ip_address], h)
            else:
                all_hosts[h.ip_address] = h
        notify("arp-scan")

        # Method 3: mDNS discovery (service names, TXT friendly names)
        if not quick:
            for h in self._mdns_discovery():
                if h.ip_address in all_hosts:
                    self._merge_host(all_hosts[h.ip_address], h)
                else:
                    all_hosts[h.ip_address] = h
            notify("mDNS")

        # Method 4: SSDP discovery (UPnP devices incl. the router)
        if not quick:
            for h in self._ssdp_discovery():
                if h.ip_address in all_hosts:
                    self._merge_host(all_hosts[h.ip_address], h)
                else:
                    all_hosts[h.ip_address] = h
            notify("SSDP")

        # Method 5: Ping sweep + ARP (hosts that don't respond to ARP directly)
        if not quick:
            for h in self._ping_sweep(on_update=lambda leases: notify("ping sweep")):
                if h.ip_address in all_hosts:
                    self._merge_host(all_hosts[h.ip_address], h)
                else:
                    all_hosts[h.ip_address] = h
            notify("ping sweep")

        # OUI manufacturer enrichment (before probing, so probes can override)
        for host in all_hosts.values():
            if host.mac_address and not host.manufacturer:
                short, full, randomized = self.oui_lookup.lookup(host.mac_address)
                if randomized:
                    host.manufacturer = "Randomized MAC"
                elif short or full:
                    host.manufacturer = short or full
        notify("OUI lookup")

        # Active enrichment (skip in quick mode)
        if not quick:
            self._identify_router(all_hosts.get(self.gateway_ip))
            notify("router identification")
            self._probe_cast_devices(
                all_hosts, on_update=lambda leases: notify("device probing"))
            notify("device probing")
            self._fetch_upnp_descriptions(all_hosts)
            notify("UPnP descriptions")
            self._resolve_missing_hostnames(all_hosts)
            notify("hostname resolution")

        hosts = list(all_hosts.values())
        hosts.sort(key=lambda h: tuple(int(x) for x in h.ip_address.split('.')))
        return hosts

    def _merge_host(self, existing: DiscoveredHost, new: DiscoveredHost) -> None:
        """Merge new host info into existing."""
        if new.mac_address and not existing.mac_address:
            existing.mac_address = new.mac_address
        existing.hostname = self._better_hostname(existing.hostname, new.hostname)
        if new.manufacturer and not existing.manufacturer:
            existing.manufacturer = new.manufacturer
        if new.device_type and not existing.device_type:
            existing.device_type = new.device_type
        if new.connection_type and not existing.connection_type:
            existing.connection_type = new.connection_type
        if new.upnp_location and not existing.upnp_location:
            existing.upnp_location = new.upnp_location
        existing.mdns_services.extend(
            s for s in new.mdns_services if s not in existing.mdns_services)
        existing.discovery_methods.extend(
            m for m in new.discovery_methods if m not in existing.discovery_methods)
        if new.source not in ("network_scan",) and existing.source == "network_scan":
            existing.source = new.source

    def _get_arp_table(self) -> List[DiscoveredHost]:
        """Get hosts from kernel ARP table."""
        hosts = []
        try:
            output = subprocess.run(
                ["ip", "neigh", "show", "dev", self.interface],
                capture_output=True, text=True, timeout=5
            ).stdout.strip()

            for line in output.split('\n'):
                line = line.strip()
                if not line:
                    continue
                # Format: 192.168.100.3 dev wlan1 lladdr 38:26:56:a2:3f:22 REACHABLE
                match = re.match(r'(\d+\.\d+\.\d+\.\d+)\s+dev\s+\w+\s+lladdr\s+([0-9a-f:]+)\s+(\w+)', line)
                if match:
                    ip, mac, state = match.groups()
                    hosts.append(DiscoveredHost(
                        ip_address=ip,
                        mac_address=mac.upper(),
                        status="Online" if state in ("REACHABLE", "STALE", "DELAY", "PROBE") else "Unknown",
                        lease_info=f"ARP table ({state})",
                        source="arp_table",
                        discovery_methods=["arp_table"],
                    ))
        except Exception as e:
            logger.debug(f"ARP table read failed: {e}")
        return hosts

    def _arp_scan(self) -> List[DiscoveredHost]:
        """Active ARP scan using arp-scan."""
        hosts = []
        try:
            output = subprocess.run(
                ["arp-scan", "--interface", self.interface, "--localnet", "--quiet"],
                capture_output=True, text=True, timeout=30
            ).stdout.strip()

            for line in output.split('\n'):
                line = line.strip()
                if not line or line.startswith(('Interface:', 'Starting', 'Ending')) \
                        or 'packets' in line.lower():
                    continue
                # Format: 192.168.100.3\t38:26:56:a2:3f:22\tTCT mobile
                parts = line.split('\t')
                if len(parts) >= 2:
                    ip = parts[0].strip()
                    mac = parts[1].strip().upper()
                    vendor = parts[2].strip() if len(parts) > 2 else ""
                    if re.match(r'\d+\.\d+\.\d+\.\d+', ip) and \
                            re.match(r'([0-9A-F]{2}:){5}[0-9A-F]{2}', mac):
                        hosts.append(DiscoveredHost(
                            ip_address=ip,
                            mac_address=mac,
                            manufacturer=vendor,
                            status="Online",
                            lease_info="arp-scan",
                            source="arp_scan",
                            discovery_methods=["arp_scan"],
                        ))
        except FileNotFoundError:
            logger.debug("arp-scan not installed")
        except Exception as e:
            logger.debug(f"arp-scan failed: {e}")
        return hosts

    def _mdns_discovery(self) -> List[DiscoveredHost]:
        """mDNS service discovery via avahi-browse.

        Extracts friendly names from TXT records (fn=), model names (md=),
        and maps service types to readable device types. Avoids UUID-style
        placeholder hostnames in favour of friendly names.
        """
        hosts = []
        try:
            output = subprocess.run(
                ["avahi-browse", "-a", "-t", "-r", "--parsable"],
                capture_output=True, text=True, timeout=15
            ).stdout.strip()

            for line in output.split('\n'):
                if not line:
                    continue
                parts = line.split(';')
                if len(parts) < 8 or parts[0] != '=':
                    continue
                # =;wlan0;IPv4;Service Name;_googlecast._tcp;local;host.local;IP;PORT;txt=...
                service_name, service_type = parts[3], parts[4]
                mdns_host = parts[6].replace('.local', '')
                addr = parts[7]
                txt_blob = parts[9] if len(parts) > 9 else ""

                if not re.fullmatch(r'\d+\.\d+\.\d+\.\d+', addr):
                    continue  # skip IPv6

                # TXT records: "fn=tcl" "md=Smart TV" ...
                fn = self._txt_value(txt_blob, 'fn')
                md = self._txt_value(txt_blob, 'md')
                am = self._txt_value(txt_blob, 'am')  # AirPlay model

                # Hostname priority: TXT friendly name > service name > mDNS host
                hostname = fn or self._clean_service_name(service_name) or mdns_host
                if self._is_uuid_like(hostname):
                    hostname = mdns_host if not self._is_uuid_like(mdns_host) else ""

                device_type = md or am or SERVICE_TYPE_MAP.get(service_type, service_type)

                hosts.append(DiscoveredHost(
                    ip_address=addr,
                    hostname=hostname,
                    device_type=device_type,
                    status="Online",
                    lease_info=f"mDNS ({service_type})",
                    source="mdns",
                    discovery_methods=["mdns"],
                    mdns_services=[service_type],
                ))
        except FileNotFoundError:
            logger.debug("avahi-browse not installed")
        except Exception as e:
            logger.debug(f"mDNS discovery failed: {e}")
        return hosts

    @staticmethod
    def _txt_value(txt_blob: str, key: str) -> str:
        """Extract a key's value from an avahi TXT blob like \"fn=tcl\" \"md=Smart TV\"."""
        if not txt_blob:
            return ""
        match = re.search(rf'\b{re.escape(key)}=([^\s"]+)', txt_blob)
        return match.group(1) if match else ""

    def _ssdp_discovery(self) -> List[DiscoveredHost]:
        """SSDP/UPnP discovery for smart devices and the router itself."""
        hosts = []
        try:
            msg = (
                'M-SEARCH * HTTP/1.1\r\n'
                'HOST: 239.255.255.250:1900\r\n'
                'MAN: "ssdp:discover"\r\n'
                'MX: 3\r\n'
                'ST: ssdp:all\r\n'
                '\r\n'
            )

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            sock.settimeout(3)

            sock.sendto(msg.encode(), ('239.255.255.250', 1900))

            seen = set()
            start = time.time()
            while time.time() - start < 4:
                try:
                    data, addr = sock.recvfrom(65535)
                    response = data.decode('utf-8', errors='ignore')
                    ip = addr[0]
                    if ip in seen:
                        continue
                    seen.add(ip)

                    location, server = "", ""
                    for line in response.split('\r\n'):
                        if line.lower().startswith('location:'):
                            location = line.split(':', 1)[1].strip()
                        elif line.lower().startswith('server:'):
                            server = line.split(':', 1)[1].strip()

                    device_type = "UPnP Device"
                    if 'InternetGatewayDevice' in response or 'WANDevice' in response:
                        device_type = "Router/Gateway"
                    elif server:
                        # e.g. "Linux/2.6, UPnP/1.0, Portable SDK for UPnP devices/1.6"
                        device_type = f"UPnP Device ({server.split(',')[-1].strip()})" \
                            if ',' in server else f"UPnP Device ({server})"

                    hosts.append(DiscoveredHost(
                        ip_address=ip,
                        device_type=device_type,
                        status="Online",
                        lease_info="SSDP/UPnP",
                        source="ssdp",
                        discovery_methods=["ssdp"],
                        upnp_location=location,
                    ))
                except socket.timeout:
                    break
                except Exception:
                    continue

            sock.close()
        except Exception as e:
            logger.debug(f"SSDP discovery failed: {e}")
        return hosts

    def _fetch_upnp_descriptions(self, all_hosts: Dict[str, DiscoveredHost]) -> None:
        """Fetch UPnP device description XML for hostnames/manufacturers."""
        for host in all_hosts.values():
            if not host.upnp_location:
                continue
            desc = self._fetch_upnp_description(host.upnp_location)
            if not desc:
                continue
            existing = all_hosts[host.ip_address]
            existing.hostname = self._better_hostname(
                existing.hostname, desc.get('friendlyName', ''))
            if desc.get('manufacturer') and not existing.manufacturer:
                existing.manufacturer = desc['manufacturer']
            if desc.get('modelName'):
                model = desc['modelName']
                existing.device_type = f"{existing.device_type} ({model})" \
                    if existing.device_type and 'UPnP' in existing.device_type \
                    else (existing.device_type or model)

    @staticmethod
    def _fetch_upnp_description(location: str) -> Optional[dict]:
        """Fetch and parse a UPnP device description XML."""
        try:
            import urllib.request
            req = urllib.request.Request(
                location, headers={'User-Agent': 'AirStrike/1.0'})
            with urllib.request.urlopen(req, timeout=5) as resp:
                xml_text = resp.read().decode('utf-8', errors='ignore')

            def tag_value(tag: str) -> str:
                m = re.search(rf'<(?:\w+:)?{tag}>([^<]+)</(?:\w+:)?{tag}>', xml_text)
                return m.group(1).strip() if m else ""

            return {
                'friendlyName': tag_value('friendlyName'),
                'manufacturer': tag_value('manufacturer'),
                'modelName': tag_value('modelName'),
                'modelDescription': tag_value('modelDescription'),
            }
        except Exception:
            return None

    def _ping_sweep(self, on_update=None) -> List[DiscoveredHost]:
        """Ping sweep the local network, then check ARP table."""
        hosts = []
        try:
            network = ipaddress.IPv4Network(self.network_cidr, strict=False)
            ips = [str(ip) for ip in network.hosts()
                   if str(ip) not in (self.local_ip, self.gateway_ip)]

            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = {executor.submit(self._ping_host, ip): ip for ip in ips}
                for future in as_completed(futures):
                    try:
                        ip, success = future.result()
                        if success:
                            mac = self._get_mac_from_arp(ip)
                            hosts.append(DiscoveredHost(
                                ip_address=ip,
                                mac_address=mac or "",
                                status="Online",
                                lease_info="Ping + ARP",
                                source="ping_sweep",
                                discovery_methods=["ping_sweep"],
                            ))
                            if on_update:
                                on_update(hosts)
                    except Exception:
                        pass
        except Exception as e:
            logger.debug(f"Ping sweep failed: {e}")
        return hosts

    def _ping_host(self, ip: str) -> tuple:
        """Ping a single host."""
        try:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip],
                capture_output=True, timeout=2
            )
            return ip, result.returncode == 0
        except Exception:
            return ip, False

    def _get_mac_from_arp(self, ip: str) -> str:
        """Get MAC address from ARP table for an IP."""
        try:
            output = subprocess.run(
                ["ip", "neigh", "show", ip, "dev", self.interface],
                capture_output=True, text=True, timeout=2
            ).stdout.strip()
            match = re.search(r'lladdr\s+([0-9a-f:]+)', output)
            if match:
                return match.group(1).upper()
        except Exception:
            pass
        return ""

    # ------------------------------------------------------------------
    # Active enrichment
    # ------------------------------------------------------------------

    def _identify_router(self, gateway_host: Optional[DiscoveredHost]) -> None:
        """Identify the router's manufacturer/model from its HTTP pages.

        Many routers (e.g. Huawei HG8546M) have no OUI entry for their MAC,
        but their login/error pages carry vendor and model strings.
        """
        if not gateway_host:
            return
        pages = []
        for path in ("/", "/index.html", "/login.html"):
            try:
                import urllib.request
                req = urllib.request.Request(
                    f"http://{self.gateway_ip}{path}",
                    headers={'User-Agent': 'Mozilla/5.0'})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    pages.append(resp.read().decode('utf-8', errors='ignore'))
            except Exception:
                continue

        body = "\n".join(pages)
        if not body:
            return

        for vendor, vendor_re, model_re in ROUTER_VENDOR_PATTERNS:
            if not re.search(vendor_re, body, re.IGNORECASE):
                continue
            model = ""
            model_match = re.search(model_re, body, re.IGNORECASE)
            if model_match:
                model = model_match.group(1)
            gateway_host.manufacturer = gateway_host.manufacturer \
                if gateway_host.manufacturer not in ("", "UNKNOWN") else vendor
            gateway_host.device_type = f"Router/Gateway ({model})" if model \
                else "Router/Gateway"
            self.router_identity = {
                "vendor": vendor,
                "model": model or "Unknown model",
                "type": "Router/Gateway",
            }
            return

        # Vendor string not matched: keep generic identity
        self.router_identity = {"vendor": "UNKNOWN", "model": "Unknown",
                                "type": "Router/Gateway"}

    def _probe_cast_devices(self, all_hosts: Dict[str, DiscoveredHost],
                             on_update=None) -> None:
        """Probe DIAL/Chromecast endpoints (port 8008/8009).

        Recovers the friendly name (e.g. 'tcl'), manufacturer, model and
        connection type (ethernet_connected) for Cast/Android TV devices.
        """
        targets = [h for h in all_hosts.values()
                   if h.ip_address not in (self.local_ip,)
                   and (any('googlecast' in s for s in h.mdns_services)
                        or not h.hostname)]
        if not targets:
            return

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(self._dial_probe, h.ip_address): h
                       for h in targets}
            for future in as_completed(futures):
                host = futures[future]
                try:
                    info = future.result()
                except Exception:
                    continue
                if not info:
                    continue
                host.hostname = self._better_hostname(
                    host.hostname, info.get('friendlyName', ''))
                if info.get('manufacturer'):
                    host.manufacturer = info['manufacturer']  # live data beats OUI
                if info.get('modelName') and not host.device_type:
                    host.device_type = info['modelName']
                if info.get('connection_type'):
                    host.connection_type = info['connection_type']
                if 'dial' not in host.discovery_methods:
                    host.discovery_methods.append('dial')
                if on_update:
                    on_update(list(all_hosts.values()))

    def _dial_probe(self, ip: str) -> Optional[dict]:
        """Probe a single host's DIAL/eureka endpoints."""
        for port in (8008, 8009):
            info = {}
            try:
                import urllib.request
                req = urllib.request.Request(
                    f"http://{ip}:{port}/ssdp/device-desc.xml",
                    headers={'User-Agent': 'AirStrike/1.0'})
                with urllib.request.urlopen(req, timeout=3) as resp:
                    xml_text = resp.read().decode('utf-8', errors='ignore')

                def tag_value(tag: str) -> str:
                    m = re.search(rf'<{tag}>([^<]+)</{tag}>', xml_text)
                    return m.group(1).strip() if m else ""

                if tag_value('friendlyName'):
                    info['friendlyName'] = tag_value('friendlyName')
                if tag_value('manufacturer'):
                    info['manufacturer'] = tag_value('manufacturer')
                if tag_value('modelName'):
                    info['modelName'] = tag_value('modelName')
            except Exception:
                pass

            try:
                import urllib.request
                import json
                req = urllib.request.Request(
                    f"http://{ip}:{port}/setup/eureka_info?options=detail",
                    headers={'User-Agent': 'AirStrike/1.0'})
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = json.loads(resp.read().decode('utf-8', errors='ignore'))
                if data.get('name') and not info.get('friendlyName'):
                    info['friendlyName'] = data['name']
                if 'ethernet_connected' in data:
                    info['connection_type'] = 'Ethernet' \
                        if data['ethernet_connected'] else 'Wi-Fi'
            except Exception:
                pass

            if info:
                return info
        return None

    def _resolve_missing_hostnames(self, all_hosts: Dict[str, DiscoveredHost]) -> None:
        """Best-effort hostname recovery: reverse DNS then NetBIOS."""
        targets = [h for h in all_hosts.values()
                   if not h.hostname
                   and h.ip_address not in (self.local_ip, self.gateway_ip)]
        if not targets:
            return

        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(2)
        try:
            for host in targets:
                if not host.hostname:
                    name = self._reverse_dns(host.ip_address)
                    if name:
                        host.hostname = name
                        host.lease_info += " (reverse DNS)"
                        continue
                    name = self._netbios_lookup(host.ip_address)
                    if name:
                        host.hostname = name
                        host.lease_info += " (NetBIOS)"
        finally:
            socket.setdefaulttimeout(old_timeout)

    def _reverse_dns(self, ip: str) -> str:
        """Try a reverse DNS lookup for a hostname."""
        try:
            name, _, _ = socket.gethostbyaddr(ip)
            return name.replace('.local', '').split('.')[0]
        except Exception:
            return ""

    def _netbios_lookup(self, ip: str) -> str:
        """Try a NetBIOS name query (Windows/Samba devices)."""
        try:
            output = subprocess.run(
                ["nmblookup", "-A", ip],
                capture_output=True, text=True, timeout=4
            ).stdout
            # First <00> UNIQUE entry is the machine name
            match = re.search(r'^\s+(\S+)\s+<00>', output, re.MULTILINE)
            return match.group(1) if match else ""
        except Exception:
            return ""

    def to_dhcp_leases(self, hosts: List[DiscoveredHost]) -> List[DhcpLease]:
        """Convert discovered hosts to DhcpLease objects for display."""
        leases = []
        for host in hosts:
            leases.append(DhcpLease(
                ip_address=host.ip_address,
                mac_address=host.mac_address,
                hostname=host.hostname,
                device_type=host.device_type,
                connection_type=host.connection_type,
                status=host.status,
                lease_time_remaining=host.lease_info,
                manufacturer=host.manufacturer,
                source=host.source,
            ))
        return leases


def discover_hosts_managed(interface: str, gateway_ip: str, local_ip: str,
                           netmask: str, quick: bool = False, on_update=None):
    """Convenience function for managed-mode host discovery.

    Args:
        on_update: Optional callback invoked during discovery:
            on_update(leases: List[DhcpLease], phase: str)

    Returns:
        (leases, router_info) where router_info may be {} if the router
        could not be identified.
    """
    discovery = ManagedModeHostDiscovery(interface, gateway_ip, local_ip, netmask)
    hosts = discovery.discover(quick=quick, on_update=on_update)
    return discovery.to_dhcp_leases(hosts), discovery.router_identity



