"""Huawei HG8546M (and similar GPON ONT) DHCP lease provider.

Based on research findings:
- Web UI at http://<gateway_ip>/ requires login (super-admin CMCCAdmin or user-provided)
- DHCP lease table accessible at LAN -> DHCP Server Configuration
- Telnet/SSH also available but requires credentials
- No unauthenticated endpoint found for lease table
- Uses form-based authentication with session cookies
"""

import re
import logging
from typing import List, Optional
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from airstrike.dhcptable.router import RouterProvider, RouterCredentials, DhcpLease, RouterAuthType

logger = logging.getLogger(__name__)


class HuaweiHG8546MProvider(RouterProvider):
    """Provider for Huawei HG8546M and similar Huawei GPON ONTs."""

    # Common endpoints for Huawei HG8546M
    LOGIN_URL = "/index.html"
    DHCP_LEASE_URL = "/html/lan/dhcpserver/dhcpserver.asp"
    DHCP_LEASE_API = "/api/lan/dhcp/lease"  # May not exist, fallback to HTML parsing

    def __init__(self, gateway_ip: str, credentials: Optional[RouterCredentials] = None):
        super().__init__(gateway_ip, credentials)
        self.base_url = f"http://{gateway_ip}"
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        })
        self._authenticated = False

    def authenticate(self) -> tuple[bool, str]:
        """Authenticate with Huawei HG8546M web UI.
        
        Uses form-based authentication. The HG8546M typically uses:
        - Username: CMCCAdmin (super-admin) or user-provided
        - Password: ISP-provided or user-provided
        """
        if self._authenticated:
            return True, ""

        if not self.credentials.password:
            return False, "No password provided. Huawei HG8546M requires administrator credentials to access DHCP lease table."

        # Try to access login page first to get any CSRF tokens or session cookies
        try:
            resp = self.session.get(urljoin(self.base_url, self.LOGIN_URL), timeout=10)
            if resp.status_code != 200:
                return False, f"Failed to access login page: HTTP {resp.status_code}"
        except requests.RequestException as e:
            return False, f"Cannot connect to router at {self.gateway_ip}: {e}"

        # Try form-based login
        # Huawei HG8546M typically posts to /login.cgi or similar
        login_data = {
            'username': self.credentials.username or 'CMCCAdmin',
            'password': self.credentials.password,
        }

        # Common login endpoints for Huawei
        login_endpoints = [
            '/login.cgi',
            '/api/user/login',
            '/cgi-bin/login',
            '/login.asp',
            '/index.html',  # Some post back to same page
        ]

        for endpoint in login_endpoints:
            try:
                resp = self.session.post(
                    urljoin(self.base_url, endpoint),
                    data=login_data,
                    timeout=10,
                    allow_redirects=True
                )
                # Check if login succeeded (redirect to main page or success indicator)
                if self._check_login_success(resp):
                    self._authenticated = True
                    logger.info(f"Authenticated successfully via {endpoint}")
                    return True, ""
            except requests.RequestException as e:
                logger.debug(f"Login attempt via {endpoint} failed: {e}")
                continue

        # If form login fails, try basic auth (some models)
        if self.credentials.auth_type == RouterAuthType.BASIC:
            self.session.auth = (self.credentials.username or 'CMCCAdmin', self.credentials.password)
            try:
                resp = self.session.get(urljoin(self.base_url, self.DHCP_LEASE_URL), timeout=10)
                if resp.status_code == 200 and 'dhcp' in resp.text.lower():
                    self._authenticated = True
                    return True, ""
            except requests.RequestException:
                pass

        return False, "Authentication failed. Check username/password. Huawei HG8546M requires admin credentials (default user: CMCCAdmin)."

    def _check_login_success(self, resp: requests.Response) -> bool:
        """Check if login response indicates success."""
        # Success indicators
        if resp.status_code == 200:
            # Check for redirect to main page
            if 'main' in resp.url or 'home' in resp.url or 'index' in resp.url:
                return True
            # Check for session cookie
            if 'sessionid' in self.session.cookies or 'SessionID' in self.session.cookies:
                return True
            # Check for absence of login form
            if 'password' not in resp.text.lower() or 'logout' in resp.text.lower():
                return True
        return False

    def get_dhcp_leases(self) -> tuple[List[DhcpLease], str]:
        """Retrieve DHCP lease table from Huawei HG8546M.

        Attempts unauthenticated access to the lease endpoints first. Only
        falls back to authentication if unauthenticated access does not
        yield a lease table.
        """
        # Attempt unauthenticated access to API + HTML endpoints
        leases, err = self._try_unauthenticated()
        if leases:
            self._authenticated = True  # Mark so we don't force re-auth on retries
            return leases, ""

        if not self._authenticated:
            success, auth_err = self.authenticate()
            if not success:
                # Report the more specific unauthenticated-attempt error if present
                return [], err or auth_err

        # Try API endpoint first (cleaner if available)
        leases, err = self._try_api_endpoint()
        if leases is not None:
            return leases, err

        # Fallback to HTML parsing
        return self._parse_html_lease_table()

    def _try_unauthenticated(self) -> tuple[Optional[List[DhcpLease]], str]:
        """Probe lease endpoints without authentication.

        Most firmware (including HG8546M) redirects or rejects these
        requests, but some builds leak the lease table without a session.
        """
        # Try API endpoint without auth
        try:
            resp = self.session.get(
                urljoin(self.base_url, self.DHCP_LEASE_API),
                headers={'Accept': 'application/json'},
                timeout=5
            )
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    data = None
                if data:
                    leases = self._parse_api_response(data)
                    if leases:
                        logger.info("Retrieved DHCP leases via unauthenticated API access")
                        return leases, ""
        except requests.RequestException:
            pass

        # Try HTML lease page without auth
        try:
            resp = self.session.get(
                urljoin(self.base_url, self.DHCP_LEASE_URL),
                timeout=5,
                allow_redirects=False
            )
            if resp.status_code == 200:
                leases, _ = self._parse_html_lease_table()
                if leases:
                    logger.info("Retrieved DHCP leases via unauthenticated HTML access")
                    return leases, ""
        except requests.RequestException:
            pass

        return None, "No password provided. Huawei HG8546M requires administrator credentials to access DHCP lease table."

    def _try_api_endpoint(self) -> tuple[Optional[List[DhcpLease]], str]:
        """Try to get leases via JSON API if available."""
        try:
            resp = self.session.get(
                urljoin(self.base_url, self.DHCP_LEASE_API),
                headers={'Accept': 'application/json'},
                timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                leases = self._parse_api_response(data)
                if leases:
                    return leases, ""
        except Exception:
            pass
        return None, ""

    def _parse_api_response(self, data: dict) -> List[DhcpLease]:
        """Parse JSON API response into DhcpLease objects."""
        leases = []
        # Expected structure varies; try common patterns
        items = data.get('data', data.get('leases', data.get('list', [])))
        for item in items:
            lease = DhcpLease(
                ip_address=item.get('IPAddress', item.get('ip', '')),
                mac_address=item.get('MACAddress', item.get('mac', '')).upper(),
                hostname=item.get('HostName', item.get('hostname', '')),
                device_type=item.get('DeviceType', item.get('type', '')),
                connection_type=item.get('ConnectionType', item.get('conn_type', '')),
                status=item.get('Status', item.get('status', '')),
                lease_time_remaining=item.get('LeaseTime', item.get('lease', '')),
                expires_at=item.get('ExpiresAt', item.get('expires', '')),
                vendor_class_id=item.get('VendorClassID', item.get('vendor_class', '')),
                client_id=item.get('ClientID', item.get('client_id', '')),
                source="router_api"
            )
            if lease.ip_address and lease.mac_address:
                leases.append(lease)
        return leases

    def _parse_html_lease_table(self) -> tuple[List[DhcpLease], str]:
        """Parse DHCP lease table from HTML page."""
        try:
            resp = self.session.get(
                urljoin(self.base_url, self.DHCP_LEASE_URL),
                timeout=15
            )
            if resp.status_code != 200:
                return [], f"Failed to access DHCP lease page: HTTP {resp.status_code}"

            soup = BeautifulSoup(resp.text, 'html.parser')
            leases = []

            # Try multiple table selectors (Huawei UI varies by firmware)
            tables = soup.find_all('table')
            for table in tables:
                # Look for tables with DHCP lease headers
                headers = [th.get_text(strip=True).lower() for th in table.find_all('th')]
                header_text = ' '.join(headers)
                
                if any(keyword in header_text for keyword in ['ip address', 'mac address', 'hostname', 'dhcp', 'lease']):
                    leases.extend(self._parse_lease_table(table))
                    if leases:
                        break

            # If no table found, try looking for specific IDs/classes
            if not leases:
                # Try common Huawei table IDs
                for table_id in ['dhcpLeaseTable', 'leaseTable', 'clientList', 'DeviceList']:
                    table = soup.find('table', id=table_id)
                    if table:
                        leases.extend(self._parse_lease_table(table))
                        if leases:
                            break

            # Last resort: parse all tables that look like lease tables
            if not leases:
                for table in tables:
                    leases.extend(self._parse_lease_table(table))
                    if leases:
                        break

            return leases, ""

        except Exception as e:
            logger.exception("Failed to parse HTML lease table")
            return [], f"Failed to parse DHCP lease table: {e}"

    def _parse_lease_table(self, table) -> List[DhcpLease]:
        """Parse a single HTML table into DhcpLease objects."""
        leases = []
        rows = table.find_all('tr')
        
        # Determine column indices by header
        headers = []
        header_row = table.find('tr')
        if header_row:
            headers = [th.get_text(strip=True).lower() for th in header_row.find_all(['th', 'td'])]

        # Map common header variations to fields
        col_map = {}
        for idx, header in enumerate(headers):
            h = header.lower()
            if 'ip' in h and 'address' in h:
                col_map['ip'] = idx
            elif 'mac' in h or 'hardware' in h:
                col_map['mac'] = idx
            elif 'host' in h or 'name' in h:
                col_map['hostname'] = idx
            elif 'device' in h and 'type' in h:
                col_map['device_type'] = idx
            elif 'connection' in h or 'interface' in h or 'port' in h:
                col_map['connection_type'] = idx
            elif 'status' in h or 'state' in h:
                col_map['status'] = idx
            elif 'lease' in h or 'time' in h or 'remain' in h or 'expire' in h:
                col_map['lease_time'] = idx
            elif 'vendor' in h or 'class' in h or 'option 60' in h:
                col_map['vendor_class'] = idx
            elif 'client' in h and 'id' in h:
                col_map['client_id'] = idx

        # Parse data rows
        for row in rows[1:]:  # Skip header
            cells = row.find_all(['td', 'th'])
            if len(cells) < 2:
                continue
            
            cell_text = [cell.get_text(strip=True) for cell in cells]
            
            # Extract fields using column map or positional heuristics
            ip = self._get_cell(cell_text, col_map, 'ip', 0)
            mac = self._get_cell(cell_text, col_map, 'mac', 1).upper()
            hostname = self._get_cell(cell_text, col_map, 'hostname', 2)
            device_type = self._get_cell(cell_text, col_map, 'device_type', 3)
            connection_type = self._get_cell(cell_text, col_map, 'connection_type', 4)
            status = self._get_cell(cell_text, col_map, 'status', 5)
            lease_time = self._get_cell(cell_text, col_map, 'lease_time', 6)
            vendor_class = self._get_cell(cell_text, col_map, 'vendor_class', 7)
            client_id = self._get_cell(cell_text, col_map, 'client_id', 8)

            # Validate MAC address format
            if not self._is_valid_mac(mac):
                continue
            if not self._is_valid_ip(ip):
                continue

            lease = DhcpLease(
                ip_address=ip,
                mac_address=mac,
                hostname=hostname if hostname != '--' else '',
                device_type=device_type if device_type != '--' else '',
                connection_type=self._normalize_connection_type(connection_type),
                status=self._normalize_status(status),
                lease_time_remaining=lease_time if lease_time != '--' else '',
                vendor_class_id=vendor_class if vendor_class != '--' else '',
                client_id=client_id if client_id != '--' else '',
                source="router_html"
            )
            leases.append(lease)

        return leases

    def _get_cell(self, cells: List[str], col_map: dict, key: str, fallback_idx: int) -> str:
        """Get cell value by column map or fallback index."""
        if key in col_map and col_map[key] < len(cells):
            return cells[col_map[key]]
        if fallback_idx < len(cells):
            return cells[fallback_idx]
        return ""

    def _is_valid_mac(self, mac: str) -> bool:
        """Validate MAC address format."""
        return bool(re.match(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$', mac))

    def _is_valid_ip(self, ip: str) -> bool:
        """Validate IP address format."""
        return bool(re.match(r'^(\d{1,3}\.){3}\d{1,3}$', ip))

    def _normalize_connection_type(self, conn_type: str) -> str:
        """Normalize connection type string."""
        conn_type = conn_type.lower()
        if 'wireless' in conn_type or 'wifi' in conn_type or 'wlan' in conn_type or 'ssid' in conn_type:
            return "Wi-Fi"
        elif 'ethernet' in conn_type or 'lan' in conn_type or 'wired' in conn_type or 'cable' in conn_type:
            return "Ethernet"
        return conn_type if conn_type else ""

    def _normalize_status(self, status: str) -> str:
        """Normalize status string."""
        status = status.lower()
        if 'online' in status or 'active' in status or 'connected' in status:
            return "Online"
        elif 'offline' in status or 'inactive' in status or 'disconnected' in status:
            return "Offline"
        return status.capitalize() if status else ""

    def get_router_info(self) -> dict:
        """Get basic router information."""
        return {
            "model": "Huawei HG8546M (or compatible)",
            "vendor": "Huawei",
            "type": "GPON ONT / ISP CPE",
        }

    def close(self) -> None:
        """Clean up session."""
        if self.session:
            self.session.close()
            self.session = None
        self._authenticated = False