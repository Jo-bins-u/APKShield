"""
apk_analyzer.py — APKShield Standalone Static Analysis Engine
==============================================================
Pure-Python APK analysis using stdlib only (zipfile, struct, xml, re, hashlib).
No external tools required.

Performs:
  • Manifest parsing (package, permissions, components, flags)
  • Certificate / signing analysis
  • Dangerous permission detection & scoring
  • String pattern scanning (URLs, IPs, crypto, obfuscation indicators)
  • DEX header analysis
  • Resource / asset scanning
  • Entropy-based obfuscation detection
  • Risk scoring (0-100) + structured findings
"""

import zipfile
import hashlib
import struct
import re
import os
import math
import json
import base64
from io import BytesIO
from datetime import datetime

try:
    import xml.etree.ElementTree as ET
except ImportError:
    ET = None


# ─────────────────────────────────────────────────────────────────────────────
# PERMISSION CLASSIFICATION
# ─────────────────────────────────────────────────────────────────────────────

DANGEROUS_PERMISSIONS = {
    # Score, category, description
    "android.permission.READ_SMS":              (15, "SMS",      "Read SMS messages — used by banking trojans"),
    "android.permission.RECEIVE_SMS":           (15, "SMS",      "Intercept incoming SMS — OTP hijacking risk"),
    "android.permission.SEND_SMS":              (12, "SMS",      "Send SMS without user interaction"),
    "android.permission.READ_CONTACTS":         (8,  "Privacy",  "Access full contact list"),
    "android.permission.READ_CALL_LOG":         (10, "Privacy",  "Access call history"),
    "android.permission.PROCESS_OUTGOING_CALLS":(10, "Privacy",  "Intercept outgoing calls"),
    "android.permission.RECORD_AUDIO":          (12, "Spyware",  "Record microphone — potential spyware"),
    "android.permission.CAMERA":                (8,  "Spyware",  "Access camera"),
    "android.permission.READ_EXTERNAL_STORAGE": (6,  "Storage",  "Read all files on device"),
    "android.permission.WRITE_EXTERNAL_STORAGE":(6,  "Storage",  "Write to external storage"),
    "android.permission.ACCESS_FINE_LOCATION":  (10, "Location", "Precise GPS location tracking"),
    "android.permission.ACCESS_COARSE_LOCATION":(6,  "Location", "Approximate location"),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (12, "Location", "Background location tracking"),
    "android.permission.GET_ACCOUNTS":          (8,  "Privacy",  "Enumerate device accounts"),
    "android.permission.USE_CREDENTIALS":       (10, "Privacy",  "Use account credentials"),
    "android.permission.AUTHENTICATE_ACCOUNTS": (10, "Privacy",  "Create/manage accounts"),
    "android.permission.MANAGE_ACCOUNTS":       (10, "Privacy",  "Manage user accounts"),
    "android.permission.BIND_DEVICE_ADMIN":     (20, "Admin",    "Device administrator — full control"),
    "android.permission.RECEIVE_BOOT_COMPLETED":(8,  "Persistence","Auto-start on device boot"),
    "android.permission.FOREGROUND_SERVICE":    (5,  "Persistence","Run persistent foreground service"),
    "android.permission.REQUEST_INSTALL_PACKAGES":(15,"Installer","Install other APKs — dropper risk"),
    "android.permission.INSTALL_PACKAGES":      (20, "Installer", "Silently install packages"),
    "android.permission.DELETE_PACKAGES":       (15, "Installer", "Delete installed packages"),
    "android.permission.CHANGE_NETWORK_STATE":  (6,  "Network",  "Modify network connectivity"),
    "android.permission.CHANGE_WIFI_STATE":     (5,  "Network",  "Control Wi-Fi"),
    "android.permission.ACCESS_WIFI_STATE":     (3,  "Network",  "Read Wi-Fi info"),
    "android.permission.INTERNET":              (2,  "Network",  "Internet access"),
    "android.permission.READ_PHONE_STATE":      (8,  "Privacy",  "Read IMEI, phone number, SIM info"),
    "android.permission.CALL_PHONE":            (8,  "Telephony","Make calls without user confirmation"),
    "android.permission.READ_PHONE_NUMBERS":    (8,  "Privacy",  "Read phone number"),
    "android.permission.SYSTEM_ALERT_WINDOW":   (12, "Overlay",  "Draw over other apps — phishing/overlay attacks"),
    "android.permission.WRITE_SETTINGS":        (10, "System",   "Modify system settings"),
    "android.permission.DISABLE_KEYGUARD":      (12, "System",   "Disable lock screen"),
    "android.permission.WAKE_LOCK":             (4,  "Battery",  "Prevent phone from sleeping"),
    "android.permission.VIBRATE":               (1,  "Hardware", "Control vibration"),
    "android.permission.USE_BIOMETRIC":         (8,  "Auth",     "Access biometric APIs"),
    "android.permission.USE_FINGERPRINT":       (8,  "Auth",     "Access fingerprint sensor"),
    "android.permission.PACKAGE_USAGE_STATS":   (10, "Privacy",  "Monitor other apps usage"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (18, "A11y", "Accessibility service — keylogging/overlay risk"),
    "android.permission.BIND_NOTIFICATION_LISTENER": (10, "Privacy","Read all notifications"),
    "android.permission.NFC":                   (5,  "NFC",      "NFC access"),
    "android.permission.BLUETOOTH":             (4,  "BT",       "Bluetooth access"),
    "android.permission.BLUETOOTH_ADMIN":       (6,  "BT",       "Control Bluetooth"),
    "android.permission.CHANGE_COMPONENT_ENABLED_STATE": (10, "System", "Hide/show app components"),
    "android.permission.MASTER_CLEAR":          (25, "Destructive","Factory reset device"),
    "android.permission.REBOOT":                (20, "Destructive","Reboot device"),
}

SUSPICIOUS_PERMISSION_COMBOS = [
    {
        "perms": {"android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.READ_SMS"},
        "msg": "Accessibility + SMS combo — classic banking trojan pattern",
        "score": 25,
    },
    {
        "perms": {"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.BIND_ACCESSIBILITY_SERVICE"},
        "msg": "Overlay + Accessibility — credential harvesting pattern",
        "score": 25,
    },
    {
        "perms": {"android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.INTERNET"},
        "msg": "Dropper pattern: can download and install additional APKs",
        "score": 20,
    },
    {
        "perms": {"android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.INTERNET", "android.permission.RECORD_AUDIO"},
        "msg": "Persistence + Internet + Microphone — potential spyware",
        "score": 20,
    },
    {
        "perms": {"android.permission.READ_SMS", "android.permission.INTERNET"},
        "msg": "SMS reading + Internet — SMS exfiltration risk",
        "score": 15,
    },
    {
        "perms": {"android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.INTERNET"},
        "msg": "Background location tracking + Internet — stalkerware pattern",
        "score": 18,
    },
    {
        "perms": {"android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.INTERNET"},
        "msg": "Camera + Microphone + Internet — surveillance capability",
        "score": 18,
    },
    {
        "perms": {"android.permission.BIND_DEVICE_ADMIN", "android.permission.INTERNET"},
        "msg": "Device admin + Internet — remote administration tool risk",
        "score": 20,
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# MALICIOUS STRING PATTERNS
# ─────────────────────────────────────────────────────────────────────────────

MALICIOUS_PATTERNS = [
    # (regex, description, score, category)
    (r'su\b',                               "Root command execution (su)",             10, "Root"),
    (r'/system/bin/sh',                     "Shell execution via /system/bin/sh",       8,  "Shell"),
    (r'Runtime\.getRuntime\(\)\.exec',      "Runtime.exec() shell command execution",  10, "Shell"),
    (r'DexClassLoader',                     "Dynamic code loading (DexClassLoader)",   12, "DynCode"),
    (r'PathClassLoader',                    "Dynamic class loading",                    8,  "DynCode"),
    (r'loadClass|forName',                  "Reflection-based class loading",           6,  "DynCode"),
    (r'java\.lang\.reflect',               "Heavy use of Java reflection",             6,  "DynCode"),
    (r'Cipher\.getInstance',               "Crypto operations detected",               4,  "Crypto"),
    (r'AES|DES|RC4|Blowfish',              "Symmetric encryption algorithms",          3,  "Crypto"),
    (r'Base64\.decode',                    "Base64 decoding (payload delivery risk)",  5,  "Obfusc"),
    (r'getDeviceId|getTelephonyManager',   "Device ID harvesting",                    8,  "Privacy"),
    (r'getSubscriberId|getSimSerialNumber', "SIM/IMSI harvesting",                    8,  "Privacy"),
    (r'getLine1Number',                    "Phone number harvesting",                  8,  "Privacy"),
    (r'ContentResolver.*SMS|Sms.*query',   "Direct SMS database access",              12, "SMS"),
    (r'android\.provider\.Telephony\.SMS', "SMS content provider access",             12, "SMS"),
    (r'onAccessibilityEvent',              "Accessibility event listener (keylogger risk)", 12, "A11y"),
    (r'dispatchGesture',                   "Automated gesture injection",             15, "A11y"),
    (r'setAction.*PACKAGE_ADDED',          "Monitoring newly installed packages",      8,  "Monitor"),
    (r'android\.intent\.action\.BOOT_COMPLETED', "Boot receiver registered",           6,  "Persist"),
    (r'JobScheduler|AlarmManager',         "Background scheduling",                    4,  "Persist"),
    (r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', "Direct IP address C2 endpoint",15, "C2"),
    (r'\.onion',                           "Tor hidden service (.onion) URL",         20, "C2"),
    (r'sendTextMessage|sendMultipartTextMessage', "Programmatic SMS sending",          12, "SMS"),
    (r'getInstalledPackages|getInstalledApplications', "Enumerating installed apps",   8,  "Privacy"),
    (r'android\.permission\.BIND_DEVICE_ADMIN', "Device admin binding in code",       15, "Admin"),
    (r'wipeData|lockNow',                  "Device admin wipe/lock capability",       18, "Admin"),
    (r'setComponentEnabledSetting',        "Component hiding (rootkit behavior)",     12, "Rootkit"),
    (r'hide.*icon|launcher.*hidden',       "Icon hiding attempt",                     10, "Rootkit"),
    (r'PackageManager\.DONT_KILL_APP',     "Preventing app kill",                      8,  "Persist"),
    (r'android\.os\.Build',               "Device fingerprinting",                    3,  "Privacy"),
    (r'KeyStore|KeyPairGenerator',         "Certificate/key generation",              4,  "Crypto"),
    (r'TrustManager.*checkServerTrusted.*\{\s*\}', "SSL pinning bypass / blind trust", 15, "SSL"),
    (r'X509TrustManager.*return',         "Custom trust manager (SSL bypass risk)",  12, "SSL"),
    (r'setHostnameVerifier.*ALLOW_ALL|ALLOW_ALL_HOSTNAME', "Hostname verification disabled", 12, "SSL"),
    (r'invokespecial|invokevirtual',       "Raw bytecode invocation (low-level)",      5,  "Obfusc"),
    (r'dalvik\.system',                   "Dalvik system API usage",                  5,  "DynCode"),
    (r'ProcessBuilder',                   "Process spawning capability",              8,  "Shell"),
    (r'chmod\s+777|chmod\s+\+x',          "Making files executable",                 10, "Shell"),
    (r'mount\s+-o\s+remount',             "Remounting filesystem (root activity)",   15, "Root"),
    (r'su\s+-c\s+|su\s+root',            "Root command execution",                  15, "Root"),
]

# ─────────────────────────────────────────────────────────────────────────────
# BINARY MANIFEST PARSER (Android binary XML)
# ─────────────────────────────────────────────────────────────────────────────

def parse_binary_manifest(data: bytes) -> dict:
    """
    Parse Android binary XML (AndroidManifest.xml inside APK).
    Returns dict with package info, permissions, activities, services, etc.
    Falls back gracefully on parse errors.
    """
    result = {
        "package": "unknown",
        "version_name": "unknown",
        "version_code": "unknown",
        "min_sdk": "unknown",
        "target_sdk": "unknown",
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "uses_features": [],
        "debuggable": False,
        "allow_backup": True,
        "network_security_config": False,
        "raw_strings": [],
    }

    try:
        # Binary XML magic: 0x00080003
        if len(data) < 8:
            return result

        magic = struct.unpack_from('<I', data, 0)[0]
        if magic != 0x00080003:
            # Try plain-text XML fallback (some tools pre-extract)
            return _parse_text_manifest(data)

        # String pool starts at offset 8
        # We'll extract all strings from the string pool
        strings = _extract_string_pool(data)
        result["raw_strings"] = strings

        # Extract key info from strings heuristically
        for s in strings:
            if s.startswith("android.permission."):
                if s not in result["permissions"]:
                    result["permissions"].append(s)
            elif re.match(r'com\.|org\.|net\.|io\.', s) and '.' in s and len(s) > 5:
                if not result["package"] or result["package"] == "unknown":
                    if not any(c in s for c in ['/', ' ', '\n']):
                        result["package"] = s

        # Try to extract package name more precisely using attribute values
        package = _extract_attribute(data, strings, "package")
        if package:
            result["package"] = package

        vname = _extract_attribute(data, strings, "versionName")
        if vname:
            result["version_name"] = vname

        # Debuggable flag
        result["debuggable"] = "true" in [s.lower() for s in strings
                                          if "debug" in s.lower() and len(s) < 20]

        # Activities/Services from string pool
        for s in strings:
            if s and len(s) > 3 and '.' in s:
                lower = s.lower()
                if 'activity' in lower and s not in result["activities"]:
                    result["activities"].append(s)
                elif 'service' in lower and s not in result["services"]:
                    result["services"].append(s)
                elif 'receiver' in lower and s not in result["receivers"]:
                    result["receivers"].append(s)

    except Exception as e:
        result["parse_error"] = str(e)

    return result


def _extract_string_pool(data: bytes) -> list:
    """Extract all strings from the binary XML string pool."""
    strings = []
    try:
        # String pool chunk starts after the XML header (8 bytes)
        # Chunk header: type(2) + headerSize(2) + chunkSize(4) + stringCount(4) + styleCount(4) + flags(4) + stringsStart(4) + stylesStart(4)
        offset = 8
        if len(data) < offset + 28:
            return strings

        chunk_type = struct.unpack_from('<H', data, offset)[0]
        if chunk_type != 0x0001:  # RES_STRING_POOL_TYPE
            return strings

        header_size = struct.unpack_from('<H', data, offset + 2)[0]
        chunk_size  = struct.unpack_from('<I', data, offset + 4)[0]
        str_count   = struct.unpack_from('<I', data, offset + 8)[0]
        flags       = struct.unpack_from('<I', data, offset + 16)[0]
        str_start   = struct.unpack_from('<I', data, offset + 20)[0]

        is_utf8 = bool(flags & (1 << 8))

        offsets_base = offset + header_size
        strings_base = offset + str_start

        for i in range(min(str_count, 5000)):
            str_offset_pos = offsets_base + i * 4
            if str_offset_pos + 4 > len(data):
                break
            str_rel_offset = struct.unpack_from('<I', data, str_offset_pos)[0]
            str_abs = strings_base + str_rel_offset

            try:
                if is_utf8:
                    s = _read_utf8_string(data, str_abs)
                else:
                    s = _read_utf16_string(data, str_abs)
                if s and len(s.strip()) > 0:
                    strings.append(s.strip())
            except Exception:
                pass

    except Exception:
        pass

    return strings


def _read_utf8_string(data, offset):
    if offset + 2 > len(data):
        return ""
    char_len = data[offset]
    if char_len & 0x80:
        char_len = ((char_len & 0x7F) << 8) | data[offset + 1]
        offset += 2
    else:
        offset += 1
    byte_len = data[offset]
    if byte_len & 0x80:
        byte_len = ((byte_len & 0x7F) << 8) | data[offset + 1]
        offset += 2
    else:
        offset += 1
    end = offset + byte_len
    if end > len(data):
        return ""
    return data[offset:end].decode('utf-8', errors='replace')


def _read_utf16_string(data, offset):
    if offset + 2 > len(data):
        return ""
    str_len = struct.unpack_from('<H', data, offset)[0]
    if str_len & 0x8000:
        str_len = ((str_len & 0x7FFF) << 16) | struct.unpack_from('<H', data, offset + 2)[0]
        offset += 4
    else:
        offset += 2
    end = offset + str_len * 2
    if end > len(data):
        return ""
    return data[offset:end].decode('utf-16-le', errors='replace')


def _extract_attribute(data, strings, attr_name):
    """Try to find an attribute value near its name in the string pool."""
    try:
        idx = next((i for i, s in enumerate(strings) if s == attr_name), None)
        if idx is None:
            return None
        # Look for a non-empty string nearby that's a plausible value
        for j in range(idx + 1, min(idx + 20, len(strings))):
            s = strings[j]
            if s and s not in ('true', 'false', '') and len(s) > 2:
                return s
    except Exception:
        pass
    return None


def _parse_text_manifest(data: bytes) -> dict:
    """Fallback: parse plain-text XML manifest."""
    result = {
        "package": "unknown", "version_name": "unknown", "version_code": "unknown",
        "min_sdk": "unknown", "target_sdk": "unknown",
        "permissions": [], "activities": [], "services": [],
        "receivers": [], "providers": [], "uses_features": [],
        "debuggable": False, "allow_backup": True,
        "network_security_config": False, "raw_strings": [],
    }
    if ET is None:
        return result
    try:
        root = ET.fromstring(data.decode('utf-8', errors='replace'))
        ns = '{http://schemas.android.com/apk/res/android}'
        result["package"] = root.get("package", "unknown")
        result["version_name"] = root.get(f"{ns}versionName", "unknown")
        result["version_code"] = root.get(f"{ns}versionCode", "unknown")

        for elem in root.iter():
            tag = elem.tag.lower()
            name = elem.get(f"{ns}name", "")
            if tag == "uses-permission" and name:
                result["permissions"].append(name)
            elif tag == "activity" and name:
                result["activities"].append(name)
            elif tag == "service" and name:
                result["services"].append(name)
            elif tag == "receiver" and name:
                result["receivers"].append(name)
            elif tag == "provider" and name:
                result["providers"].append(name)
            elif tag == "application":
                result["debuggable"] = elem.get(f"{ns}debuggable", "false").lower() == "true"
                result["allow_backup"] = elem.get(f"{ns}allowBackup", "true").lower() == "true"
                if elem.get(f"{ns}networkSecurityConfig"):
                    result["network_security_config"] = True
            elif tag == "uses-sdk":
                result["min_sdk"] = elem.get(f"{ns}minSdkVersion", "unknown")
                result["target_sdk"] = elem.get(f"{ns}targetSdkVersion", "unknown")
    except Exception as e:
        result["parse_error"] = str(e)
    return result


# ─────────────────────────────────────────────────────────────────────────────
# CERTIFICATE ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def analyze_certificate(apk_zip: zipfile.ZipFile) -> dict:
    """Extract and analyze APK signing certificate."""
    cert_info = {
        "found": False,
        "self_signed": None,
        "sha256": None,
        "subject": None,
        "issuer": None,
        "v1_signed": False,
        "v2_signed": False,
        "expired": False,
        "debug_cert": False,
        "findings": [],
    }

    # Look for certificate files
    cert_files = [f for f in apk_zip.namelist()
                  if re.match(r'META-INF/.*\.(RSA|DSA|EC)', f, re.IGNORECASE)]

    if not cert_files:
        cert_files = [f for f in apk_zip.namelist()
                      if re.match(r'META-INF/.*\.SF$', f, re.IGNORECASE)]
        cert_info["v1_signed"] = bool(cert_files)
        cert_info["findings"].append("No binary certificate found — app may use v2+ signing only")
        return cert_info

    cert_info["v1_signed"] = True

    try:
        cert_data = apk_zip.read(cert_files[0])
        cert_info["found"] = True
        cert_info["sha256"] = hashlib.sha256(cert_data).hexdigest()

        # Parse DER-encoded certificate (simplified)
        # Check for debug certificate fingerprint patterns
        cert_hex = cert_data.hex()

        # Common debug cert indicators
        debug_indicators = [
            "Android Debug",
            "debug.keystore",
            b"Android Debug".hex(),
        ]
        cert_str = cert_data.decode('latin-1', errors='replace')
        if any(ind.lower() in cert_str.lower() for ind in ["android debug", "androiddebugkey"]):
            cert_info["debug_cert"] = True
            cert_info["findings"].append("DEBUG certificate detected — not suitable for production/distribution")

        # Try to extract subject/issuer from ASN.1 (very basic)
        subject = _extract_cert_field(cert_data, b'\x55\x04\x03')  # commonName OID
        if subject:
            cert_info["subject"] = subject

        # Self-signed check (subject == issuer in a basic sense)
        # If we can't differentiate, mark as potentially self-signed
        if cert_info["subject"]:
            cert_info["self_signed"] = True  # Most APK dev certs are self-signed
            cert_info["findings"].append(f"Self-signed certificate: {cert_info['subject']}")
        else:
            cert_info["self_signed"] = True
            cert_info["findings"].append("Self-signed certificate (subject could not be parsed)")

    except Exception as e:
        cert_info["findings"].append(f"Certificate parse error: {str(e)}")

    # Check for v2 signature block
    try:
        # V2 signing block magic: "APK Sig Block 42"
        with apk_zip.open('AndroidManifest.xml') as f:
            pass  # If this opens, zip is readable
        # V2 block detection would require reading raw APK bytes
        cert_info["v2_signed"] = False  # Would need raw file access
    except Exception:
        pass

    return cert_info


def _extract_cert_field(cert_data: bytes, oid: bytes) -> str:
    """Very basic ASN.1 field extraction by OID."""
    try:
        idx = cert_data.find(oid)
        if idx == -1:
            return None
        # After OID, skip tag+length bytes to get to the value
        pos = idx + len(oid) + 2
        if pos >= len(cert_data):
            return None
        # Read length
        length = cert_data[pos]
        pos += 1
        if pos + length > len(cert_data):
            return None
        value = cert_data[pos:pos + length]
        return value.decode('utf-8', errors='replace').strip()
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# DEX ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def analyze_dex(dex_data: bytes) -> dict:
    """Parse DEX header and extract class/method counts."""
    info = {
        "valid": False,
        "version": None,
        "class_count": 0,
        "method_count": 0,
        "field_count": 0,
        "string_count": 0,
        "findings": [],
    }

    # DEX magic: "dex\n035\0" or similar
    if len(dex_data) < 112:
        return info

    magic = dex_data[:4]
    if magic != b'dex\n':
        return info

    info["valid"] = True
    info["version"] = dex_data[4:7].decode('ascii', errors='replace')

    try:
        # DEX header layout (little-endian)
        string_ids_size = struct.unpack_from('<I', dex_data, 0x38)[0]
        type_ids_size   = struct.unpack_from('<I', dex_data, 0x40)[0]
        proto_ids_size  = struct.unpack_from('<I', dex_data, 0x48)[0]
        field_ids_size  = struct.unpack_from('<I', dex_data, 0x50)[0]
        method_ids_size = struct.unpack_from('<I', dex_data, 0x58)[0]
        class_defs_size = struct.unpack_from('<I', dex_data, 0x60)[0]

        info["string_count"] = string_ids_size
        info["class_count"]  = class_defs_size
        info["method_count"] = method_ids_size
        info["field_count"]  = field_ids_size

        if class_defs_size > 5000:
            info["findings"].append(f"Very large DEX: {class_defs_size} classes — may indicate code injection or bloated obfuscation")
        if string_ids_size > 50000:
            info["findings"].append(f"Unusually high string count ({string_ids_size}) — possible obfuscation")

    except Exception as e:
        info["findings"].append(f"DEX header parse error: {str(e)}")

    return info


# ─────────────────────────────────────────────────────────────────────────────
# ENTROPY ANALYSIS (obfuscation detection)
# ─────────────────────────────────────────────────────────────────────────────

def calculate_entropy(data: bytes) -> float:
    """Shannon entropy of byte data. >7.0 suggests encryption/compression."""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    entropy = 0.0
    length = len(data)
    for f in freq:
        if f > 0:
            p = f / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


# ─────────────────────────────────────────────────────────────────────────────
# STRING EXTRACTION FROM DEX
# ─────────────────────────────────────────────────────────────────────────────

def extract_strings_from_dex(dex_data: bytes, min_len: int = 6) -> list:
    """Extract printable strings from DEX binary data."""
    pattern = re.compile(rb'[\x20-\x7E]{' + str(min_len).encode() + rb',}')
    strings = []
    for match in pattern.finditer(dex_data):
        s = match.group().decode('ascii', errors='replace')
        strings.append(s)
    return strings


def scan_strings_for_patterns(strings: list) -> list:
    """Scan a list of strings against malicious pattern database."""
    findings = []
    seen_categories = {}

    for pattern, description, score, category in MALICIOUS_PATTERNS:
        if category in seen_categories and seen_categories[category] >= 2:
            continue  # Don't spam same category
        regex = re.compile(pattern, re.IGNORECASE)
        matched = any(regex.search(s) for s in strings)
        if matched:
            findings.append({
                "type": "code_pattern",
                "category": category,
                "description": description,
                "score": score,
            })
            seen_categories[category] = seen_categories.get(category, 0) + 1

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# URL / IP EXTRACTION
# ─────────────────────────────────────────────────────────────────────────────

def extract_urls_and_ips(strings: list) -> dict:
    """Extract URLs and IP addresses from strings."""
    url_pattern = re.compile(r'https?://[^\s\'"<>]{8,}', re.IGNORECASE)
    ip_pattern  = re.compile(r'\b(\d{1,3}\.){3}\d{1,3}(:\d+)?\b')
    onion_pattern = re.compile(r'[a-z2-7]{16,56}\.onion', re.IGNORECASE)

    urls = []
    ips  = []
    onions = []

    for s in strings:
        for u in url_pattern.findall(s):
            if u not in urls:
                urls.append(u)
        for ip in ip_pattern.findall(s):
            ip_str = ip[0] + (ip[1] if ip[1] else '')
            if ip_str not in ips:
                ips.append(ip_str)
        if onion_pattern.search(s):
            onions.append(s)

    return {
        "urls": urls[:30],
        "ips": ips[:20],
        "onion_urls": onions,
        "hardcoded_url_count": len(urls),
        "hardcoded_ip_count": len(ips),
    }


# ─────────────────────────────────────────────────────────────────────────────
# ASSET / RESOURCE ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def analyze_assets(apk_zip: zipfile.ZipFile) -> dict:
    """Check assets and resources for suspicious files."""
    files = apk_zip.namelist()
    findings = []
    suspicious_extensions = ['.exe', '.bat', '.sh', '.ps1', '.elf', '.so', '.jar', '.dex']
    asset_dex_files = []
    native_libs = []
    high_entropy_files = []

    for f in files:
        lower = f.lower()
        ext = os.path.splitext(lower)[1]

        if ext in suspicious_extensions:
            findings.append({
                "type": "suspicious_asset",
                "description": f"Suspicious embedded file: {f}",
                "score": 15,
                "category": "Embedded",
            })

        if lower.endswith('.dex') and not lower.startswith('classes'):
            asset_dex_files.append(f)
            findings.append({
                "type": "hidden_dex",
                "description": f"Hidden DEX file in assets: {f}",
                "score": 20,
                "category": "DynCode",
            })

        if lower.endswith('.so'):
            native_libs.append(f)

        # Check entropy of assets
        try:
            if lower.startswith('assets/') and not ext in ['.png', '.jpg', '.mp4', '.mp3']:
                data = apk_zip.read(f)
                if len(data) > 1024:
                    ent = calculate_entropy(data)
                    if ent > 7.5:
                        high_entropy_files.append((f, ent))
                        findings.append({
                            "type": "high_entropy",
                            "description": f"High-entropy asset (encrypted/obfuscated?): {f} (entropy={ent})",
                            "score": 8,
                            "category": "Obfusc",
                        })
        except Exception:
            pass

    # Check for overlapping/confusing resource names (repackaging indicator)
    if 'res/drawable-xxhdpi-v4/ic_launcher.png' not in files and \
       'res/mipmap-xxhdpi-v4/ic_launcher.png' not in files:
        if not any('ic_launcher' in f for f in files):
            findings.append({
                "type": "missing_launcher_icon",
                "description": "No launcher icon found — possible headless/service malware or stripped repack",
                "score": 5,
                "category": "Repack",
            })

    return {
        "total_files": len(files),
        "native_libs": native_libs,
        "asset_dex_files": asset_dex_files,
        "high_entropy_files": [f for f, _ in high_entropy_files],
        "findings": findings,
    }


# ─────────────────────────────────────────────────────────────────────────────
# REPACKAGING INDICATORS
# ─────────────────────────────────────────────────────────────────────────────

def check_repackaging(manifest: dict, cert_info: dict, strings: list) -> list:
    """Heuristic repackaging / trojanization detection."""
    findings = []

    # Generic package names
    pkg = manifest.get("package", "")
    generic_pkgs = ["com.example", "com.test", "com.demo", "org.test", "com.app"]
    if any(pkg.startswith(g) for g in generic_pkgs):
        findings.append({
            "type": "generic_package",
            "description": f"Generic/test package name: {pkg} — often used by repackaged apps",
            "score": 8,
            "category": "Repack",
        })

    # Package name mismatch with claimed app name (hard to check without Play Store)
    # Heuristic: very short package names
    parts = pkg.split('.')
    if len(parts) < 2:
        findings.append({
            "type": "invalid_package",
            "description": f"Invalid package name format: {pkg}",
            "score": 8,
            "category": "Repack",
        })

    # Debug cert in non-debug build
    if cert_info.get("debug_cert"):
        findings.append({
            "type": "debug_cert_in_release",
            "description": "Debug signing certificate used — not a legitimate release build",
            "score": 12,
            "category": "Cert",
        })

    # Presence of multiple .dex files (multidex) — normal, but flag if >4
    dex_classes = [s for s in strings if re.match(r'classes\d*\.dex', s)]
    if len(dex_classes) > 4:
        findings.append({
            "type": "many_dex_files",
            "description": f"Unusually many DEX files ({len(dex_classes)}) — may indicate large code injection",
            "score": 5,
            "category": "Repack",
        })

    # Debuggable flag in release
    if manifest.get("debuggable"):
        findings.append({
            "type": "debuggable_flag",
            "description": "Application has android:debuggable=true — allows runtime inspection",
            "score": 8,
            "category": "Debug",
        })

    # Backup allowed (minor)
    if manifest.get("allow_backup", True):
        findings.append({
            "type": "backup_allowed",
            "description": "android:allowBackup=true — app data can be extracted via ADB backup",
            "score": 3,
            "category": "Privacy",
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# SCORE COMPUTATION
# ─────────────────────────────────────────────────────────────────────────────

def compute_risk_score(all_findings: list, manifest: dict, cert_info: dict) -> int:
    """
    Compute a 0–100 risk score from all findings.
    Uses a logarithmic accumulation to prevent runaway scores.
    """
    raw = 0
    for f in all_findings:
        raw += f.get("score", 0)

    # Permission scores
    perms = set(manifest.get("permissions", []))
    for perm, (score, _, _) in DANGEROUS_PERMISSIONS.items():
        if perm in perms:
            raw += score

    # Permission combo bonuses
    for combo in SUSPICIOUS_PERMISSION_COMBOS:
        if combo["perms"].issubset(perms):
            raw += combo["score"]

    # Cert penalties
    if cert_info.get("debug_cert"):
        raw += 10

    # Logarithmic cap: score = 100 * (1 - e^(-raw/80))
    # This gives ~50 at raw=55, ~75 at raw=110, ~90 at raw=180
    import math
    score = int(100 * (1 - math.exp(-raw / 80)))
    return min(score, 100)


def determine_verdict(risk_score: int) -> str:
    if risk_score >= 70:
        return "FAKE/MALICIOUS"
    elif risk_score >= 45:
        return "SUSPICIOUS"
    elif risk_score >= 20:
        return "POTENTIALLY RISKY"
    else:
        return "SAFE"


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ANALYSIS FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def analyze_apk(file_data: bytes, filename: str) -> dict:
    """
    Full APK static analysis.
    
    Args:
        file_data: Raw APK bytes
        filename: Original filename for display
    
    Returns:
        dict with complete analysis results
    """
    result = {
        "filename": filename,
        "file_size": len(file_data),
        "file_size_human": _human_size(len(file_data)),
        "sha256": hashlib.sha256(file_data).hexdigest(),
        "md5":    hashlib.md5(file_data).hexdigest(),
        "sha1":   hashlib.sha1(file_data).hexdigest(),

        # Analysis sections
        "manifest": {},
        "certificate": {},
        "dex": {},
        "assets": {},
        "network": {},

        # Findings
        "all_findings": [],
        "permission_findings": [],
        "code_findings": [],
        "cert_findings": [],
        "repack_findings": [],
        "asset_findings": [],

        # Summary
        "risk_score": 0,
        "verdict": "UNKNOWN",
        "dangerous_permissions": [],
        "permission_combos_triggered": [],
        "strings_scanned": 0,
        "analysis_time": None,
        "error": None,
    }

    start = datetime.utcnow()

    # ── 1. Validate ZIP/APK ──────────────────────────────────
    if not zipfile.is_zipfile(BytesIO(file_data)):
        result["error"] = "File is not a valid ZIP/APK archive"
        result["risk_score"] = 80
        result["verdict"] = "INVALID"
        return result

    try:
        apk_zip = zipfile.ZipFile(BytesIO(file_data), 'r')
    except zipfile.BadZipFile as e:
        result["error"] = f"Corrupted ZIP/APK: {str(e)}"
        result["risk_score"] = 75
        result["verdict"] = "INVALID"
        return result

    zip_names = apk_zip.namelist()

    # ── 2. Check mandatory APK files ─────────────────────────
    has_manifest = 'AndroidManifest.xml' in zip_names
    has_dex      = any(n.startswith('classes') and n.endswith('.dex') for n in zip_names)

    if not has_manifest:
        result["all_findings"].append({
            "type": "missing_manifest",
            "description": "AndroidManifest.xml is missing — invalid or stripped APK",
            "score": 30,
            "category": "Structure",
        })

    if not has_dex:
        result["all_findings"].append({
            "type": "missing_dex",
            "description": "No classes.dex found — APK may be incomplete or obfuscated",
            "score": 20,
            "category": "Structure",
        })

    # ── 3. Parse Manifest ────────────────────────────────────
    manifest = {}
    if has_manifest:
        try:
            manifest_data = apk_zip.read('AndroidManifest.xml')
            manifest = parse_binary_manifest(manifest_data)
        except Exception as e:
            manifest = {"parse_error": str(e), "permissions": []}

    result["manifest"] = manifest
    pkg_name = manifest.get("package", "unknown")
    app_name = manifest.get("app_name", None) or _guess_app_name(pkg_name, filename)

    # ── 4. Permission Analysis ───────────────────────────────
    perms = set(manifest.get("permissions", []))
    dangerous_found = []
    perm_score_total = 0

    for perm in perms:
        if perm in DANGEROUS_PERMISSIONS:
            score, category, description = DANGEROUS_PERMISSIONS[perm]
            dangerous_found.append({
                "permission": perm,
                "category": category,
                "description": description,
                "score": score,
            })
            perm_score_total += score

    result["dangerous_permissions"] = dangerous_found
    result["permission_findings"] = [
        {"type": "dangerous_permission", "description": f"[{d['category']}] {d['permission']}: {d['description']}", "score": d["score"], "category": d["category"]}
        for d in dangerous_found
    ]

    # Permission combos
    for combo in SUSPICIOUS_PERMISSION_COMBOS:
        if combo["perms"].issubset(perms):
            result["permission_combos_triggered"].append(combo["msg"])
            result["all_findings"].append({
                "type": "perm_combo",
                "description": f"⚠ Permission combo: {combo['msg']}",
                "score": combo["score"],
                "category": "PermCombo",
            })

    # ── 5. Certificate Analysis ──────────────────────────────
    cert_info = analyze_certificate(apk_zip)
    result["certificate"] = cert_info
    for finding in cert_info.get("findings", []):
        result["cert_findings"].append({
            "type": "cert",
            "description": finding,
            "score": 5,
            "category": "Cert",
        })

    # ── 6. DEX Analysis ──────────────────────────────────────
    all_strings = []
    dex_count = 0
    for name in zip_names:
        if name.startswith('classes') and name.endswith('.dex'):
            dex_count += 1
            try:
                dex_data = apk_zip.read(name)
                dex_info = analyze_dex(dex_data)
                if dex_count == 1:
                    result["dex"] = dex_info

                # Entropy check
                ent = calculate_entropy(dex_data)
                if ent > 7.2:
                    result["all_findings"].append({
                        "type": "high_entropy_dex",
                        "description": f"DEX file {name} has high entropy ({ent}) — possible encryption/obfuscation",
                        "score": 10,
                        "category": "Obfusc",
                    })

                # String extraction
                strings = extract_strings_from_dex(dex_data)
                all_strings.extend(strings)

                # Per-DEX findings
                for f in dex_info.get("findings", []):
                    result["all_findings"].append({"type": "dex", "description": f, "score": 5, "category": "DEX"})

            except Exception as e:
                result["all_findings"].append({
                    "type": "dex_read_error",
                    "description": f"Could not read {name}: {str(e)}",
                    "score": 0,
                    "category": "Error",
                })

    result["strings_scanned"] = len(all_strings)

    # ── 7. Code Pattern Scanning ─────────────────────────────
    code_findings = scan_strings_for_patterns(all_strings)
    result["code_findings"] = code_findings
    result["all_findings"].extend(code_findings)

    # ── 8. Network / URL Analysis ────────────────────────────
    network_info = extract_urls_and_ips(all_strings)
    result["network"] = network_info

    if network_info["onion_urls"]:
        result["all_findings"].append({
            "type": "onion_url",
            "description": f"Tor .onion C2 address found in code",
            "score": 25,
            "category": "C2",
        })
    if network_info["hardcoded_ip_count"] > 3:
        result["all_findings"].append({
            "type": "many_hardcoded_ips",
            "description": f"{network_info['hardcoded_ip_count']} hardcoded IP addresses — potential C2 infrastructure",
            "score": 12,
            "category": "C2",
        })

    # ── 9. Asset Analysis ────────────────────────────────────
    asset_info = analyze_assets(apk_zip)
    result["assets"] = asset_info
    result["asset_findings"] = asset_info["findings"]
    result["all_findings"].extend(asset_info["findings"])

    # ── 10. Repackaging Detection ────────────────────────────
    repack_findings = check_repackaging(manifest, cert_info, all_strings)
    result["repack_findings"] = repack_findings
    result["all_findings"].extend(repack_findings)

    # ── 11. Compute Risk Score ───────────────────────────────
    result["risk_score"] = compute_risk_score(result["all_findings"], manifest, cert_info)
    result["verdict"] = determine_verdict(result["risk_score"])

    # Set these before _build_summary so it can reference them
    result["package_name"] = pkg_name
    result["app_name"] = app_name
    result["analysis_time"] = (datetime.utcnow() - start).total_seconds()

    # ── 12. Build human-readable findings list ───────────────
    result["findings_summary"] = _build_summary(result)

    apk_zip.close()
    return result


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _human_size(n: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB']:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _guess_app_name(package: str, filename: str) -> str:
    """Guess a display name from package or filename."""
    if package and package != "unknown":
        parts = package.split('.')
        if len(parts) >= 2:
            return parts[-1].replace('_', ' ').title()
    name = os.path.splitext(filename)[0]
    return name.replace('_', ' ').replace('-', ' ').title()


def _build_summary(result: dict) -> list:
    """Build a concise list of human-readable finding strings."""
    lines = []

    # Top-level stats
    lines.append(f"File: {result['filename']} ({result['file_size_human']})")
    lines.append(f"SHA256: {result['sha256'][:32]}…")
    lines.append(f"Package: {result['package_name']}")
    lines.append(f"Permissions: {len(result['manifest'].get('permissions', []))} total, "
                 f"{len(result['dangerous_permissions'])} dangerous")

    # Cert
    cert = result.get("certificate", {})
    if cert.get("debug_cert"):
        lines.append("⚠ DEBUG signing certificate detected")
    elif cert.get("self_signed"):
        lines.append("ℹ Self-signed certificate")

    # Dangerous permissions (top 5 by score)
    sorted_perms = sorted(result["dangerous_permissions"], key=lambda x: x["score"], reverse=True)
    for dp in sorted_perms[:5]:
        lines.append(f"🔐 [{dp['category']}] {dp['permission'].split('.')[-1]}: {dp['description']}")

    # Permission combos
    for combo in result.get("permission_combos_triggered", []):
        lines.append(f"🚨 COMBO: {combo}")

    # Code findings (top 8 by score)
    sorted_code = sorted(result["code_findings"], key=lambda x: x["score"], reverse=True)
    for f in sorted_code[:8]:
        lines.append(f"⚠ [{f['category']}] {f['description']}")

    # Repackaging
    for f in result["repack_findings"]:
        lines.append(f"📦 {f['description']}")

    # Asset findings
    for f in result["asset_findings"][:3]:
        lines.append(f"📁 {f['description']}")

    # Network
    net = result.get("network", {})
    if net.get("hardcoded_ip_count", 0) > 0:
        lines.append(f"🌐 {net['hardcoded_ip_count']} hardcoded IP address(es) found")
    if net.get("onion_urls"):
        lines.append(f"🧅 Tor .onion URLs detected in code")

    # DEX info
    dex = result.get("dex", {})
    if dex.get("valid"):
        lines.append(f"📊 DEX: {dex.get('class_count', 0)} classes, {dex.get('method_count', 0)} methods")

    return lines


# ─────────────────────────────────────────────────────────────────────────────
# COMPARISON ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def compare_results(model_result: dict, mobsf_result: dict) -> dict:
    """
    Compare our model's analysis results against MobSF's results.
    Returns a structured comparison with agreement score and diff analysis.
    """
    model_score   = model_result.get("risk_score", 0)
    mobsf_score_raw = mobsf_result.get("mobsf_score", 50)
    mobsf_risk    = 100 - int(mobsf_score_raw)  # Convert MobSF security score to risk score

    model_verdict = model_result.get("verdict", "UNKNOWN")
    mobsf_verdict = _risk_to_verdict(mobsf_risk)

    score_delta = abs(model_score - mobsf_risk)

    # Agreement level
    if score_delta <= 10:
        agreement = "HIGH"
        agreement_pct = 95
    elif score_delta <= 20:
        agreement = "GOOD"
        agreement_pct = 80
    elif score_delta <= 35:
        agreement = "MODERATE"
        agreement_pct = 60
    else:
        agreement = "LOW"
        agreement_pct = 35

    verdict_match = model_verdict == mobsf_verdict

    return {
        "model_risk_score": model_score,
        "mobsf_risk_score": mobsf_risk,
        "mobsf_security_score": mobsf_score_raw,
        "score_delta": score_delta,
        "model_verdict": model_verdict,
        "mobsf_verdict": mobsf_verdict,
        "verdict_match": verdict_match,
        "agreement_level": agreement,
        "agreement_pct": agreement_pct,
        "model_unique_findings": len(model_result.get("all_findings", [])),
        "mobsf_score_note": f"MobSF security score {mobsf_score_raw}/100 → risk {mobsf_risk}/100",
        "comparison_note": _build_comparison_note(model_score, mobsf_risk, model_verdict, mobsf_verdict),
    }


def _risk_to_verdict(risk_score: int) -> str:
    if risk_score >= 70: return "FAKE/MALICIOUS"
    if risk_score >= 45: return "SUSPICIOUS"
    if risk_score >= 20: return "POTENTIALLY RISKY"
    return "SAFE"


def _build_comparison_note(model_score, mobsf_risk, model_verdict, mobsf_verdict):
    delta = abs(model_score - mobsf_risk)
    if delta <= 10 and model_verdict == mobsf_verdict:
        return "Both engines agree closely on this APK's risk level."
    elif model_verdict == mobsf_verdict:
        return f"Verdicts match, but risk scores differ by {delta} points. Slight disagreement in severity."
    else:
        direction = "more" if model_score > mobsf_risk else "less"
        return (f"Verdict disagreement: APKShield model rates this {direction} risky than MobSF. "
                f"Delta: {delta} points. Manual review recommended.")
