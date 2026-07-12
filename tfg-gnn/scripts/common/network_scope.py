from __future__ import annotations

from copy import deepcopy
from ipaddress import ip_address, ip_network
from pathlib import Path
import json
import re


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = ROOT / "configs" / "network_scope.yaml"
EXAMPLE_CONFIG_PATH = ROOT / "configs" / "network_scope.example.yaml"
DEFAULT_ENTERPRISE_CONTEXT_PATH = ROOT / "configs" / "entorno_empresa.yaml"


DEFAULT_CONFIG = {
    "enterprise_networks": ["intranet", "dmz", "firewall"],
    "external_network_names": ["external", "internet", "wan"],
    "special_network_names": ["multicast", "broadcast", "special", "unknown_special"],
    "asset_classification": {
        "protected_network_names": ["intranet", "dmz", "firewall"],
        "known_scenario_network_names": ["intranet", "dmz", "firewall", "internet"],
        "external_network_names": ["external"],
        "special_network_names": ["special"],
    },
    "enterprise_cidrs": [],
    "external_cidrs": [],
    "ignored_or_special_cidrs": [
        "0.0.0.0/32",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "ff00::/8",
    ],
    "role_hints": {
        "enterprise": ["server", "client", "workstation", "firewall", "gateway", "internal"],
        "external": ["external", "internet"],
        "special": ["multicast", "broadcast"],
    },
    "service_classification": {
        "inherit_from_destination_ip": True,
        "min_windows_for_candidate": 3,
        "min_flows_for_candidate": 10,
        "min_unique_sources_for_candidate": 1,
        "scan_fanout_port_threshold": 50,
        "scan_fanout_window_threshold": 1,
        "scan_phase_keywords": ["scan", "discovery", "recon"],
        "candidate_port_hint_enabled": True,
        "common_service_ports": [20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 445, 587, 993, 995, 1194, 3306, 5432, 8080, 8443],
    },
    "fallback_policy": {
        "use_device_network_property": False,
        "use_role_hints": False,
        "use_rfc1918_if_no_network_property": True,
        "rfc1918_classification": "private_observed",
        "unknown_classification": "unknown_observed",
    },
    "enterprise_context_path": str(DEFAULT_ENTERPRISE_CONTEXT_PATH),
}


UNKNOWN_VALUES = {"", "none", "null", "nan", "na", "n/a", "unknown", "undefined"}


def normalize_scope(value) -> str:
    text = str(value or "").strip().lower()
    text = re.sub(r"[^a-z0-9]+", "_", text).strip("_")
    return text


def _merge_config(base: dict, override: dict) -> dict:
    merged = deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_config(merged[key], value)
        elif value is not None:
            merged[key] = value
    return merged


def _parse_scalar(value: str):
    lower = value.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in {"null", "none"}:
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value.strip("\"'")


def _simple_yaml_load(text: str) -> dict:
    lines = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        lines.append((indent, line.strip()))

    def parse_list(index: int, indent: int):
        values = []
        while index < len(lines):
            current_indent, stripped = lines[index]
            if current_indent != indent or not stripped.startswith("- "):
                break
            values.append(_parse_scalar(stripped[2:].strip()))
            index += 1
        return values, index

    def parse_dict(index: int, indent: int):
        data = {}
        while index < len(lines):
            current_indent, stripped = lines[index]
            if current_indent < indent:
                break
            if current_indent > indent:
                index += 1
                continue
            if stripped.startswith("- "):
                break
            if ":" not in stripped:
                index += 1
                continue
            key, value = stripped.split(":", 1)
            key = key.strip()
            value = value.strip()
            index += 1
            if value:
                data[key] = [] if value == "[]" else _parse_scalar(value)
                continue
            if index < len(lines) and lines[index][0] > current_indent:
                child_indent, child_stripped = lines[index]
                if child_stripped.startswith("- "):
                    data[key], index = parse_list(index, child_indent)
                else:
                    data[key], index = parse_dict(index, child_indent)
            else:
                data[key] = {}
        return data, index

    parsed, _ = parse_dict(0, 0)
    return parsed


def load_network_scope_config(path=None) -> dict:
    config_path = Path(path) if path else DEFAULT_CONFIG_PATH
    if not config_path.exists() and not path:
        config_path = EXAMPLE_CONFIG_PATH
    config = deepcopy(DEFAULT_CONFIG)
    if config_path.exists():
        text = config_path.read_text(encoding="utf-8")
        try:
            import yaml  # type: ignore

            loaded = yaml.safe_load(text) or {}
        except Exception:
            loaded = _simple_yaml_load(text)
        config = _merge_config(config, loaded)
        config["_config_path"] = str(config_path)
    else:
        config["_config_path"] = None
    context_path = config.get("enterprise_context_path") or DEFAULT_ENTERPRISE_CONTEXT_PATH
    config["enterprise_context"] = load_enterprise_context(context_path)
    return config


def load_enterprise_context(path=None) -> dict:
    context_path = Path(path) if path else DEFAULT_ENTERPRISE_CONTEXT_PATH
    if not context_path.is_absolute():
        context_path = ROOT / context_path
    if not context_path.exists():
        return {"_config_path": None, "subnets": {}, "known_servers": {}}
    text = context_path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text) or {}
    except Exception:
        loaded = _simple_yaml_load(text)
    loaded["_config_path"] = str(context_path)
    loaded.setdefault("subnets", {})
    loaded.setdefault("known_servers", {})
    return loaded


def _cfg_list(config: dict, section: str, key: str, fallback_key: str | None = None) -> list:
    section_data = config.get(section, {}) if isinstance(config.get(section), dict) else {}
    values = section_data.get(key)
    if values is None and fallback_key:
        values = config.get(fallback_key)
    return values or []


def _cfg_int(config: dict, section: str, key: str, default: int) -> int:
    value = (config.get(section, {}) or {}).get(key, default)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _cfg_bool(config: dict, section: str, key: str, default: bool) -> bool:
    value = (config.get(section, {}) or {}).get(key, default)
    if isinstance(value, bool):
        return value
    return normalize_scope(value) in {"true", "1", "yes", "y"}


def _normalized_set(values) -> set[str]:
    return {normalize_scope(value) for value in values or [] if normalize_scope(value)}


def _clean_metadata_value(value) -> str:
    text = normalize_scope(value)
    return "" if text in UNKNOWN_VALUES else text


def _metadata(metadata: dict | None, *keys) -> str:
    metadata = metadata or {}
    for key in keys:
        value = _clean_metadata_value(metadata.get(key))
        if value:
            return value
    return ""


def _raw_metadata(metadata: dict | None, *keys):
    metadata = metadata or {}
    for key in keys:
        value = metadata.get(key)
        if value is not None and str(value).strip():
            return value
    return None


def _networks(values) -> list:
    networks = []
    for value in values or []:
        try:
            networks.append(ip_network(str(value), strict=False))
        except ValueError:
            continue
    return networks


def _ip(value):
    try:
        text = str(value or "").strip()
        if not text or normalize_scope(text) in UNKNOWN_VALUES:
            return None
        return ip_address(text)
    except ValueError:
        return None


def _service_ip(service_metadata: dict | None):
    metadata = service_metadata or {}
    ip_value = _raw_metadata(metadata, "ip", "serviceIp", "dstIp")
    if ip_value:
        return ip_value
    service_id = str(_raw_metadata(metadata, "id", "serviceId") or "")
    if ":" in service_id:
        return service_id.split(":", 1)[0]
    return ""


def _port(value) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def is_special_ip(ip) -> bool:
    parsed = _ip(ip)
    if parsed is None:
        return False
    return (
        parsed.is_multicast
        or parsed.is_unspecified
        or parsed.is_reserved
        or str(parsed) == "255.255.255.255"
    )


def is_private_ip(ip) -> bool:
    parsed = _ip(ip)
    return bool(parsed and parsed.is_private)


def _classify_from_name(name: str, config: dict):
    if not name:
        return None
    if name in {normalize_scope(v) for v in config.get("special_network_names", [])}:
        return "special_endpoint", "network_property"
    if name in {normalize_scope(v) for v in config.get("enterprise_networks", [])}:
        return "enterprise_asset", "network_property"
    if name in {normalize_scope(v) for v in config.get("external_network_names", [])}:
        return "external_endpoint", "network_property"
    return None


def _classify_from_role(role: str, config: dict):
    if not role:
        return None
    hints = config.get("role_hints", {})
    for scope_name, target_scope in [
        ("special", "special_endpoint"),
        ("enterprise", "enterprise_asset"),
        ("external", "external_endpoint"),
    ]:
        for hint in hints.get(scope_name, []) or []:
            if normalize_scope(hint) and normalize_scope(hint) in role:
                return target_scope, "role_hint"
    return None


def _classify_from_cidr(parsed, config: dict):
    if parsed is None:
        return None
    for network in _networks(config.get("ignored_or_special_cidrs", [])):
        if parsed in network:
            return "special_endpoint", "special_rule"
    for network in _networks(config.get("enterprise_cidrs", [])):
        if parsed in network:
            return "enterprise_asset", "cidr_config"
    for network in _networks(config.get("external_cidrs", [])):
        if parsed in network:
            return "external_endpoint", "cidr_config"
    return None


def _ip_result(scope: str, network_zone: str, source: str) -> dict:
    return {
        "scope": scope,
        "networkZone": network_zone or scope,
        "contextRole": "",
        "contextSubnet": "",
        "contextNetwork": network_zone or scope,
        "isEnterpriseAsset": scope == "enterprise_asset",
        "isExternalEndpoint": scope == "external_endpoint",
        "isSpecialEndpoint": scope == "special_endpoint",
        "classificationSource": source,
    }


def _context_subnets(config: dict) -> dict:
    context = config.get("enterprise_context", {}) or {}
    return context.get("subnets", {}) or {}


def _context_known_servers(config: dict) -> dict:
    context = config.get("enterprise_context", {}) or {}
    return context.get("known_servers", {}) or {}


def _context_subnet_for_ip(ip, config: dict):
    parsed = _ip(ip)
    if parsed is None:
        return None, None
    for key, data in _context_subnets(config).items():
        cidr = data.get("cidr") if isinstance(data, dict) else None
        if not cidr:
            continue
        try:
            if parsed in ip_network(str(cidr), strict=False):
                return str(key), data
        except ValueError:
            continue
    return None, None


def _context_role_for_ip(ip, config: dict) -> str:
    data = _context_known_servers(config).get(str(ip), {})
    return str((data or {}).get("role") or "")


def _context_ip_result(ip, config: dict):
    subnet_key, subnet = _context_subnet_for_ip(ip, config)
    if not subnet:
        return None
    context_role = _context_role_for_ip(ip, config)
    network_zone = normalize_scope(subnet.get("networkZone") or subnet_key)
    scope = normalize_scope(subnet.get("scope") or "unknown_observed")
    if scope == "protected_enterprise_asset":
        base_scope = "enterprise_asset"
    elif scope == "external_observed_endpoint":
        base_scope = "external_endpoint"
    elif scope == "special_endpoint":
        base_scope = "special_endpoint"
    else:
        base_scope = scope
    result = _ip_result(base_scope, network_zone, "enterprise_context")
    result.update(
        {
            "contextRole": context_role,
            "contextSubnet": subnet_key,
            "contextNetwork": network_zone,
            "contextTitle": str(subnet.get("title") or subnet_key),
            "contextPrefix": str(subnet.get("prefix") or ""),
            "contextScope": scope,
            "classificationSource": "enterprise_context",
        }
    )
    return result


def classify_ip(ip, metadata=None, config=None) -> dict:
    config = config or load_network_scope_config()
    parsed = _ip(ip)
    network_name = _metadata(metadata, "network", "networkZone", "srcNetwork", "dstNetwork")
    role_name = _metadata(metadata, "role", "srcRole", "dstRole")
    raw_ip = normalize_scope(ip)
    fallback = config.get("fallback_policy", {})

    if parsed is None and raw_ip in UNKNOWN_VALUES:
        scope = fallback.get("unknown_classification", "unknown_observed")
        return _ip_result(scope, network_name or scope, "unknown")

    cidr_match = _classify_from_cidr(parsed, config)
    if cidr_match and cidr_match[0] == "special_endpoint":
        return _ip_result("special_endpoint", network_name or "special", "special_rule")
    if is_special_ip(ip):
        return _ip_result("special_endpoint", network_name or "special", "special_rule")

    context_match = _context_ip_result(ip, config)
    if context_match:
        return context_match

    if fallback.get("use_device_network_property", True):
        by_name = _classify_from_name(network_name, config)
        if by_name:
            return _ip_result(by_name[0], network_name or by_name[0], by_name[1])

    if fallback.get("use_role_hints", True):
        by_role = _classify_from_role(role_name, config)
        if by_role:
            return _ip_result(by_role[0], network_name or by_role[0], by_role[1])

    if cidr_match:
        return _ip_result(cidr_match[0], network_name or cidr_match[0], cidr_match[1])

    if parsed is not None and parsed.is_global:
        return _ip_result("external_endpoint", network_name or "external", "ip_global_rule")

    if fallback.get("use_rfc1918_if_no_network_property", True) and is_private_ip(ip):
        scope = fallback.get("rfc1918_classification", "private_observed")
        return _ip_result(scope, network_name or scope, "rfc1918_fallback")

    scope = fallback.get("unknown_classification", "unknown_observed")
    return _ip_result(scope, network_name or scope, "unknown")


def classify_asset_role(ip, metadata=None, config=None) -> dict:
    config = config or load_network_scope_config()
    base = classify_ip(ip, metadata=metadata, config=config)
    network_name = _metadata(metadata, "network", "networkZone", "srcNetwork", "dstNetwork")
    protected_names = _normalized_set(_cfg_list(config, "asset_classification", "protected_network_names", "enterprise_networks"))
    known_names = _normalized_set(_cfg_list(config, "asset_classification", "known_scenario_network_names"))
    external_names = _normalized_set(_cfg_list(config, "asset_classification", "external_network_names", "external_network_names"))
    special_names = _normalized_set(_cfg_list(config, "asset_classification", "special_network_names", "special_network_names"))

    source = base.get("classificationSource", "unknown")
    if base["isSpecialEndpoint"] or network_name in special_names:
        asset_scope = "special_endpoint"
        source = "special_rule" if base["isSpecialEndpoint"] else "network_property"
    elif network_name in protected_names or base["scope"] == "enterprise_asset":
        asset_scope = "protected_enterprise_asset"
        source = "network_property" if network_name in protected_names else source
    elif network_name in known_names:
        asset_scope = "known_scenario_asset"
        source = "network_property"
    elif network_name in external_names or base["isExternalEndpoint"]:
        asset_scope = "external_observed_endpoint"
        source = "network_property" if network_name in external_names else source
    else:
        asset_scope = "unknown_observed_endpoint"
        source = source if source != "ip_global_rule" else "unknown"

    is_protected = asset_scope == "protected_enterprise_asset"
    is_known = is_protected or asset_scope == "known_scenario_asset" or network_name in known_names
    is_external = asset_scope == "external_observed_endpoint"
    is_special = asset_scope == "special_endpoint"
    return {
        **base,
        "assetScope": asset_scope,
        "isProtectedEnterpriseAsset": is_protected,
        "isKnownScenarioAsset": is_known and not is_external and not is_special,
        "isExternalObservedEndpoint": is_external,
        "isSpecialEndpoint": is_special,
        "isEnterpriseAsset": is_protected or (is_known and not is_external and not is_special),
        "isExternalEndpoint": is_external,
        "classificationSource": source,
    }


def _service_observations(observations=None) -> dict:
    observations = observations or {}
    return {
        "observedWindows": _port(observations.get("observedWindows")),
        "observedFlows": _port(observations.get("observedFlows")),
        "uniqueSources": _port(observations.get("uniqueSources")),
        "maxPortFanoutToSameTarget": _port(observations.get("maxPortFanoutToSameTarget")),
        "scanPhaseHintCount": _port(observations.get("scanPhaseHintCount")),
    }


def classify_service_endpoint(service_metadata, observations=None, config=None) -> dict:
    config = config or load_network_scope_config()
    metadata = service_metadata or {}
    ip = _service_ip(metadata)
    asset = classify_asset_role(
        ip,
        metadata={
            "role": _raw_metadata(metadata, "role", "dstRole"),
            "network": _raw_metadata(metadata, "network", "networkZone", "dstNetwork"),
        },
        config=config,
    )

    if asset["isSpecialEndpoint"]:
        service_scope = "special_service_endpoint"
    elif asset["isExternalObservedEndpoint"]:
        service_scope = "external_service_endpoint"
    elif asset["isProtectedEnterpriseAsset"] or asset["isKnownScenarioAsset"]:
        service_scope = "enterprise_service_endpoint_observed"
    else:
        service_scope = "unknown_service_endpoint"

    return {
        "scope": service_scope,
        "serviceScope": service_scope,
        "networkZone": asset.get("networkZone"),
        "isEnterpriseServiceEndpointObserved": service_scope == "enterprise_service_endpoint_observed",
        "isExternalServiceEndpoint": service_scope == "external_service_endpoint",
        "isSpecialServiceEndpoint": service_scope == "special_service_endpoint",
        "classificationSource": "service_ip_scope" if service_scope != "unknown_service_endpoint" else "unknown",
        "assetScope": asset.get("assetScope"),
    }


def _phase_or_label_scan_hint(service_metadata, observations, config) -> bool:
    keywords = _normalized_set(_cfg_list(config, "service_classification", "scan_phase_keywords"))
    if not keywords:
        return False
    text_parts = []
    for source in [service_metadata or {}, observations or {}]:
        for key in ["phase", "label", "dominantAttackPhase", "dominantLabel", "phases", "labels"]:
            value = source.get(key)
            if isinstance(value, list):
                text_parts.extend(str(item) for item in value)
            elif value is not None:
                text_parts.append(str(value))
    text = normalize_scope(" ".join(text_parts))
    return any(keyword and keyword in text for keyword in keywords)


def detect_scanned_port_endpoint(service_metadata, observations=None, config=None) -> bool:
    config = config or load_network_scope_config()
    endpoint = classify_service_endpoint(service_metadata, observations=observations, config=config)
    if not endpoint["isEnterpriseServiceEndpointObserved"]:
        return False
    obs = _service_observations(observations)
    fanout_threshold = _cfg_int(config, "service_classification", "scan_fanout_port_threshold", 50)
    window_threshold = _cfg_int(config, "service_classification", "scan_fanout_window_threshold", 1)
    fanout_scan = (
        obs["maxPortFanoutToSameTarget"] >= fanout_threshold
        and 0 < obs["observedWindows"] <= window_threshold
    )
    hint_scan = obs["scanPhaseHintCount"] > 0 or _phase_or_label_scan_hint(service_metadata, observations, config)
    return fanout_scan or hint_scan


def is_candidate_enterprise_service(service_metadata, observations=None, config=None) -> bool:
    config = config or load_network_scope_config()
    endpoint = classify_service_endpoint(service_metadata, observations=observations, config=config)
    if not endpoint["isEnterpriseServiceEndpointObserved"]:
        return False
    if detect_scanned_port_endpoint(service_metadata, observations=observations, config=config):
        return False
    obs = _service_observations(observations)
    port = _port((service_metadata or {}).get("port"))
    common_ports = {_port(value) for value in _cfg_list(config, "service_classification", "common_service_ports")}
    common_port_hint = _cfg_bool(config, "service_classification", "candidate_port_hint_enabled", True) and port in common_ports
    return (
        obs["observedWindows"] >= _cfg_int(config, "service_classification", "min_windows_for_candidate", 3)
        or obs["observedFlows"] >= _cfg_int(config, "service_classification", "min_flows_for_candidate", 10)
        or obs["uniqueSources"] >= _cfg_int(config, "service_classification", "min_unique_sources_for_candidate", 1)
        or (common_port_hint and obs["observedWindows"] > 0 and obs["observedFlows"] > 0)
    )


def classify_service_kind(service_metadata, observations=None, config=None) -> dict:
    config = config or load_network_scope_config()
    endpoint = classify_service_endpoint(service_metadata, observations=observations, config=config)
    obs = _service_observations(observations)
    service_kind = "unknown_service_endpoint"
    source = endpoint.get("classificationSource", "unknown")

    if endpoint["isSpecialServiceEndpoint"]:
        service_kind = "special_service_endpoint"
        source = "service_ip_scope"
    elif endpoint["isExternalServiceEndpoint"]:
        service_kind = "external_service_endpoint"
        source = "service_ip_scope"
    elif detect_scanned_port_endpoint(service_metadata, observations=observations, config=config):
        service_kind = "scanned_port_endpoint"
        source = "phase_keyword_hint" if obs["scanPhaseHintCount"] > 0 or _phase_or_label_scan_hint(service_metadata, observations, config) else "scan_fanout_heuristic"
    elif is_candidate_enterprise_service(service_metadata, observations=observations, config=config):
        service_kind = "candidate_enterprise_service"
        source = "recurrence_heuristic"
    elif endpoint["isEnterpriseServiceEndpointObserved"]:
        service_kind = "enterprise_service_endpoint_observed"
        source = "service_ip_scope"

    return {
        **endpoint,
        "serviceKind": service_kind,
        "isEnterpriseServiceEndpointObserved": endpoint["isEnterpriseServiceEndpointObserved"],
        "isCandidateEnterpriseService": service_kind == "candidate_enterprise_service",
        "isScannedPortEndpoint": service_kind == "scanned_port_endpoint",
        "isExternalServiceEndpoint": service_kind == "external_service_endpoint",
        "isSpecialServiceEndpoint": service_kind == "special_service_endpoint",
        "isEnterpriseService": endpoint["isEnterpriseServiceEndpointObserved"],
        "isExternalService": service_kind == "external_service_endpoint",
        "isSpecialService": service_kind == "special_service_endpoint",
        "classificationSource": endpoint.get("classificationSource", "unknown"),
        "serviceClassificationSource": source,
        **obs,
    }


def classify_service(ip, port=None, proto=None, metadata=None, config=None) -> dict:
    metadata = {
        **(metadata or {}),
        "ip": ip,
        "port": port,
        "proto": proto,
    }
    return classify_service_kind(metadata, observations=None, config=config)


def scope_to_labels(scope) -> list[str]:
    normalized = normalize_scope(scope)
    mapping = {
        "enterprise_asset": ["EnterpriseAsset"],
        "protected_enterprise_asset": ["EnterpriseAsset", "ProtectedEnterpriseAsset", "KnownScenarioAsset"],
        "known_scenario_asset": ["EnterpriseAsset", "KnownScenarioAsset"],
        "external_endpoint": ["ExternalEndpoint", "ExternalObservedEndpoint"],
        "external_observed_endpoint": ["ExternalEndpoint", "ExternalObservedEndpoint"],
        "special_endpoint": ["SpecialEndpoint"],
        "enterprise_service": ["EnterpriseService", "EnterpriseServiceEndpointObserved"],
        "enterprise_service_endpoint_observed": ["EnterpriseService", "EnterpriseServiceEndpointObserved"],
        "candidate_enterprise_service": ["EnterpriseService", "EnterpriseServiceEndpointObserved", "CandidateEnterpriseService"],
        "scanned_port_endpoint": ["EnterpriseServiceEndpointObserved", "ScannedPortEndpoint"],
        "external_service_endpoint": ["ExternalServiceEndpoint"],
        "special_service_endpoint": ["SpecialServiceEndpoint"],
    }
    return mapping.get(normalized, [])


def _demo():
    config = load_network_scope_config()
    samples = ["0.0.0.0", "224.0.0.1", "255.255.255.255", "8.8.8.8", "10.0.0.5", "ff02::1", ""]
    return {sample: classify_asset_role(sample, config=config) for sample in samples}


if __name__ == "__main__":
    print(json.dumps(_demo(), indent=2, ensure_ascii=False))
