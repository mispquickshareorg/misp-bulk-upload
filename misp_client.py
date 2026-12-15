"""MISP client for creating DDoS and Artex events."""

import logging
import time
from functools import wraps
from typing import Any, Dict, Iterable, List, Optional, Tuple, Callable

import requests
from urllib3.util.retry import Retry
from pymisp import ExpandedPyMISP, MISPEvent, MISPObject, MISPAttribute
from pymisp.exceptions import PyMISPError

logger = logging.getLogger(__name__)


class MISPClientError(Exception):
    pass


class MISPConnectionError(MISPClientError):
    pass


class MISPValidationError(MISPClientError):
    pass


class MISPTagCheckError(MISPValidationError):
    """Event created, but MISP did not attach every expected galaxy tag. Fix it in MISP; do not re-upload."""

    def __init__(self, message: str, event_id: Any = None, url: str = "", missing: Optional[List[str]] = None):
        super().__init__(message)
        self.event_id = event_id
        self.url = url
        self.missing = list(missing or [])

# Event types supported by create_event: fixed galaxy tags plus optional technique tags.
EVENT_TYPES: Dict[str, Dict[str, Any]] = {
    "ddos": {
        "label": "DDoS",
        "fixed_tags": ['misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"'],
        "techniques": {},
    },
    "artex": {
        "label": "Artex",
        "fixed_tags": ['misp-galaxy:tool="ARTEX"'],
        "techniques": {
            "scanning": 'misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"',
            "exploitation": 'misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"',
            "brute-force": 'misp-galaxy:mitre-attack-pattern="Brute Force - T1110"',
        },
    },
}

# MITRE technique IDs accepted as aliases for the technique keys
TECHNIQUE_ALIASES: Dict[str, str] = {
    "t1595": "scanning",
    "t1190": "exploitation",
    "t1110": "brute-force",
}


def normalize_event_type(value: Optional[str]) -> str:
    """Return the canonical event type; blank or None means ``ddos``."""
    cleaned = (value or "").strip().lower()
    if not cleaned:
        return "ddos"
    if cleaned not in EVENT_TYPES:
        raise MISPValidationError(
            f"Unknown event type '{value.strip()}'. Must be one of: {', '.join(EVENT_TYPES)}"
        )
    return cleaned


def normalize_techniques(event_type: str, techniques: Optional[Iterable[str]]) -> List[str]:
    """Return technique keys: keys or T-IDs, case-insensitive, empties dropped, duplicates collapsed in first-seen order."""
    if isinstance(techniques, str):
        techniques = [techniques]
    pieces = [str(t).strip().lower() for t in (techniques or [])]
    pieces = [p for p in pieces if p]
    if not pieces:
        return []

    valid = EVENT_TYPES[event_type]["techniques"]
    if not valid:
        raise MISPValidationError("Techniques are only allowed for Artex events")

    result: List[str] = []
    for piece in pieces:
        key = TECHNIQUE_ALIASES.get(piece, piece)
        if key not in valid:
            aliases = ", ".join(a.upper() for a in TECHNIQUE_ALIASES)
            raise MISPValidationError(
                f"Unknown technique '{piece}'. Must be one of: {', '.join(valid)} ({aliases})"
            )
        if key not in result:
            result.append(key)
    return result


def missing_tags(expected: Iterable[str], event: Any) -> List[str]:
    """Expected tags not on the event. misp-galaxy: tags count only as resolved galaxy clusters, not as plain tags."""
    clusters = set()
    for galaxy in (getattr(event, "galaxies", None) or []):
        for cluster in (getattr(galaxy, "clusters", None) or []):
            clusters.add(getattr(cluster, "tag_name", None))
    tags = {getattr(t, "name", None) for t in (getattr(event, "tags", None) or [])}
    return [t for t in expected if t not in (clusters if t.startswith("misp-galaxy:") else tags)]


def _retry(max_attempts=3, backoff=2.0, exceptions=(requests.RequestException, PyMISPError)):
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(1, max_attempts + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    if attempt >= max_attempts:
                        raise MISPConnectionError(f"Failed after {max_attempts} attempts: {e}") from e
                    wait = backoff ** attempt
                    logger.warning(f"{func.__name__} attempt {attempt}/{max_attempts} failed, retrying in {wait}s")
                    time.sleep(wait)
        return wrapper
    return decorator


class MISPClient:
    LOCAL_WORKFLOW_TAG = 'workflow:state="draft"'
    VALID_TLP_LEVELS = ["clear", "green", "amber", "red"]

    _TEMPLATE_META = {
        "ja3":      {"uuid": "09b45449-5d6e-492c-a68a-cb2e188cbfac", "version": 4},
        "ja3s":     {"uuid": "7f377f66-d128-4b97-897f-592d06ba2ff7", "version": 5},
        "ja4-plus": {"uuid": "2c15c75e-e7db-4b62-8d17-633e7571818f", "version": 2},
    }

    TLS_OBJECT_FINGERPRINTS = {
        "ja3":    {"object_name": "ja3",      "attribute_name": "ja3-fingerprint-md5",  "attribute_type": "ja3-fingerprint-md5"},
        "ja3s":   {"object_name": "ja3s",     "attribute_name": "ja3s-fingerprint-md5", "attribute_type": "ja3-fingerprint-md5"},
        "ja4":    {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4"},
        "ja4s":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4S"},
        "ja4h":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4H"},
        "ja4x":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4X"},
        "ja4t":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4T"},
        "ja4ts":  {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4TS"},
        "ja4ssh": {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4SSH"},
    }

    TLS_ATTRIBUTE_FINGERPRINTS = {
        "jarm":        "jarm-fingerprint",
        "hassh":       "hassh-md5",
        "hasshserver": "hasshserver-md5",
    }

    TLS_FINGERPRINT_TYPES = {
        **{k: v["attribute_name"] for k, v in TLS_OBJECT_FINGERPRINTS.items()},
        **TLS_ATTRIBUTE_FINGERPRINTS,
    }

    def __init__(self, url: str, api_key: str, verify_ssl: bool = True, timeout: int = 30):
        if not url or not url.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        if not api_key:
            raise ValueError("API key must not be empty")

        self.url = url.rstrip("/")
        self._api_key = api_key
        self.verify_ssl = verify_ssl
        self.timeout = timeout

        if not verify_ssl:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        try:
            self.client = ExpandedPyMISP(
                url=self.url, key=self._api_key, ssl=self.verify_ssl, timeout=self.timeout
            )
        except Exception as e:
            raise MISPConnectionError(f"Failed to initialize MISP client: {e}") from e

        self._test_connection()

    @_retry(max_attempts=3)
    def _test_connection(self):
        try:
            self.client.misp_instance_version
        except Exception as e:
            raise MISPConnectionError(f"Failed to connect to MISP: {e}") from e

    def _validate_ip_address(self, ip: str) -> bool:
        import ipaddress
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False

    def _validate_port(self, port: int) -> bool:
        return isinstance(port, int) and 1 <= port <= 65535

    def _validate_tls_fingerprint(self, fp_type: str, fp_value: str) -> bool:
        import re
        if not fp_value or not isinstance(fp_value, str):
            return False
        fp_value = fp_value.strip()
        fp_type = fp_type.lower()
        if fp_type in ("ja3", "ja3s"):
            return bool(re.match(r'^[a-fA-F0-9]{32}$', fp_value))
        if fp_type.startswith("ja4"):
            return bool(re.match(r'^[a-zA-Z0-9_]{10,50}$', fp_value))
        if fp_type == "jarm":
            return bool(re.match(r'^[a-fA-F0-9]{62}$', fp_value))
        if fp_type in ("hassh", "hasshserver"):
            return bool(re.match(r'^[a-fA-F0-9]{32}$', fp_value))
        return bool(re.match(r'^[a-zA-Z0-9_\-:]+$', fp_value))

    def create_ddos_event(
        self,
        event_name: str,
        event_date: str,
        attacker_ips: List[str],
        destination_ips: Optional[List[str]] = None,
        destination_ports: Optional[List[int]] = None,
        annotation_text: str = "",
        tlp: str = "green",
        tls_fingerprints: Optional[Dict[str, List[str]]] = None,
    ) -> Dict[str, Any]:
        """Create a DDoS event (see create_event)."""
        return self.create_event(
            event_name=event_name,
            event_date=event_date,
            attacker_ips=attacker_ips,
            destination_ips=destination_ips,
            destination_ports=destination_ports,
            annotation_text=annotation_text,
            tlp=tlp,
            tls_fingerprints=tls_fingerprints,
            event_type="ddos",
        )

    @_retry(max_attempts=3)
    def create_event(
        self,
        event_name: str,
        event_date: str,
        attacker_ips: List[str],
        destination_ips: Optional[List[str]] = None,
        destination_ports: Optional[List[int]] = None,
        annotation_text: str = "",
        tlp: str = "green",
        tls_fingerprints: Optional[Dict[str, List[str]]] = None,
        event_type: str = "ddos",
        techniques: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        event_type = normalize_event_type(event_type)
        technique_keys = normalize_techniques(event_type, techniques)
        type_config = EVENT_TYPES[event_type]

        if not event_name or not event_name.strip():
            raise MISPValidationError("Event name must not be empty")
        if not event_date or not event_date.strip():
            raise MISPValidationError("Event date must not be empty")
        if not attacker_ips:
            raise MISPValidationError("At least one attacker IP is required")

        for ip in attacker_ips:
            if not self._validate_ip_address(ip):
                raise MISPValidationError(f"Invalid attacker IP: {ip}")

        if destination_ips:
            for ip in destination_ips:
                if not self._validate_ip_address(ip):
                    raise MISPValidationError(f"Invalid destination IP: {ip}")

        tlp_lower = tlp.lower()
        if tlp_lower not in self.VALID_TLP_LEVELS:
            raise MISPValidationError(f"Invalid TLP level: {tlp}. Must be one of {self.VALID_TLP_LEVELS}")

        if tls_fingerprints:
            for fp_type, fp_values in tls_fingerprints.items():
                if fp_type.lower() not in self.TLS_FINGERPRINT_TYPES:
                    raise MISPValidationError(f"Unknown TLS fingerprint type: {fp_type}")
                for fp_value in fp_values:
                    if not self._validate_tls_fingerprint(fp_type, fp_value):
                        raise MISPValidationError(f"Invalid {fp_type} fingerprint: {fp_value}")

        try:
            event = MISPEvent()
            event.info = event_name
            event.date = event_date
            event.add_tag(f"tlp:{tlp_lower}")
            expected_tags = list(type_config["fixed_tags"])
            expected_tags += [type_config["techniques"][k] for k in technique_keys]
            for galaxy_tag in expected_tags:
                event.add_tag(galaxy_tag)
            event.add_tag(self.LOCAL_WORKFLOW_TAG)

            if annotation_text:
                ann = MISPObject("annotation")
                ann.add_attribute("text", value=annotation_text)
                event.add_object(ann)

            ip_port_obj = MISPObject("ip-port")
            for ip in attacker_ips:
                ip_port_obj.add_attribute("ip-src", value=ip)
            if destination_ips:
                for idx, dest_ip in enumerate(destination_ips):
                    ip_port_obj.add_attribute("ip-dst", value=dest_ip)
                    if destination_ports and idx < len(destination_ports):
                        port = destination_ports[idx]
                        if self._validate_port(port):
                            ip_port_obj.add_attribute("dst-port", value=str(port))
            ip_port_obj.comment = "Attacker IPs" + (" and Destination IPs/Ports" if destination_ips else "")
            event.add_object(ip_port_obj)

            if tls_fingerprints:
                for fp_type, fp_values in tls_fingerprints.items():
                    fp_type_lower = fp_type.lower()
                    if fp_type_lower in self.TLS_OBJECT_FINGERPRINTS:
                        obj_info = self.TLS_OBJECT_FINGERPRINTS[fp_type_lower]
                        for fp_value in fp_values:
                            fp_obj = MISPObject(obj_info["object_name"], strict=False)
                            tmeta = self._TEMPLATE_META.get(obj_info["object_name"])
                            if tmeta:
                                fp_obj.template_uuid = tmeta["uuid"]
                                fp_obj.template_version = tmeta["version"]
                            fp_obj.add_attribute(
                                obj_info["attribute_name"],
                                value=fp_value.strip(),
                                type=obj_info["attribute_type"],
                                to_ids=True,
                            )
                            if "ja4_type" in obj_info:
                                fp_obj.add_attribute("ja4-type", value=obj_info["ja4_type"], type="text", disable_correlation=True)
                            fp_obj.comment = f"{fp_type.upper()} TLS fingerprint"
                            event.add_object(fp_obj)
                    elif fp_type_lower in self.TLS_ATTRIBUTE_FINGERPRINTS:
                        misp_attr_type = self.TLS_ATTRIBUTE_FINGERPRINTS[fp_type_lower]
                        for fp_value in fp_values:
                            attr = MISPAttribute()
                            attr.type = misp_attr_type
                            attr.value = fp_value.strip()
                            attr.comment = f"{fp_type.upper()} TLS fingerprint"
                            attr.to_ids = True
                            event.add_attribute(**attr.to_dict())

            response = self.client.add_event(event, pythonify=True)
            event_id = response.id
            event_uuid = response.uuid

        except PyMISPError as e:
            raise MISPConnectionError(f"Failed to create event: {e}") from e
        except MISPValidationError:
            raise
        except Exception as e:
            raise MISPClientError(f"Unexpected error: {e}") from e

        # Outside the try/except so the error is neither re-wrapped nor retried.
        event_url = f"{self.url}/events/view/{event_id}"
        missing = self._check_tags(event_id, expected_tags, response)
        if missing:
            raise MISPTagCheckError(
                f"Event {event_id} was created as a draft ({event_url}) but MISP "
                f"did not apply tag(s) as galaxy clusters: {missing}. Update "
                f"galaxies on the MISP server and check the API user has tagger "
                f"rights, then fix the tags in MISP. Do not upload this event again.",
                event_id=event_id, url=event_url, missing=missing,
            )

        return {
            "success": True,
            "event_id": event_id,
            "event_uuid": event_uuid,
            "event_name": event_name,
            "event_type": event_type,
            "url": event_url,
        }

    def _check_tags(self, event_id: Any, expected: List[str], response: Any) -> List[str]:
        """Missing tags on the add_event reply; if any, re-read the event once (no retry, never raises)."""
        missing = missing_tags(expected, response)
        if not missing:
            return missing
        logger.info("Tag check: re-reading event %s from MISP", event_id)
        try:
            stored = self.client.get_event(event_id, pythonify=True)
        except Exception as e:
            logger.warning(f"Tag check: could not re-read event {event_id}: {e}")
            return missing
        return missing_tags(expected, stored)
