# Configuration file for Fake APK Detector

# MobSF Configuration
MOBSF_HOST = "127.0.0.1"
MOBSF_PORT = 8000
MOBSF_API_KEY = "5ff057dc7fb65d67b60c128ac10e205444370a382a2ebd9a2916cdbf3e02ae8d"

# Flask Configuration
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 5000
FLASK_DEBUG = True
MAX_UPLOAD_SIZE_MB = 100

# Detection Thresholds
RISK_THRESHOLD_SAFE = 20
RISK_THRESHOLD_RISKY = 40
RISK_THRESHOLD_SUSPICIOUS = 70

# Risk Scores for Different Indicators
RISK_SCORES = {
    "packing_obfuscation": 25,
    "excessive_permissions": 30,
    "moderate_permissions": 15,
    "high_risk_permissions": 20,
    "suspicious_package_name": 25,
    "no_certificate": 30,
    "debug_certificate": 20,
    "clear_text_traffic": 15,
    "dynamic_code_loading": 20,
    "code_obfuscation": 15,
    "binary_issues": 25,
    "malware_detected": 50,
    "brand_impersonation": 35
}

# Suspicious Package Name Keywords
SUSPICIOUS_KEYWORDS = [
    'mod', 'hack', 'free', 'crack', 'pro.unlock',
    'premium.free', 'generator', 'cheat', 'unlimited',
    'bypass', 'patched', 'cracked', 'modded', 'hacked'
]

# Known Legitimate Package Prefixes
LEGITIMATE_PREFIXES = [
    'com.google.',
    'com.android.',
    'com.samsung.',
    'com.facebook.',
    'com.whatsapp',
    'com.instagram.',
    'com.twitter.',
    'com.spotify.',
    'com.netflix.',
    'com.microsoft.',
    'com.apple.',
    'com.adobe.',
    'com.amazon.',
    'com.snapchat.',
    'com.tiktok.',
    'com.discord.',
    'com.reddit.',
    'com.telegram.',
    'com.uber.',
    'com.airbnb.'
]

# High-Risk Permissions
HIGH_RISK_PERMISSIONS = [
    'android.permission.READ_SMS',
    'android.permission.SEND_SMS',
    'android.permission.RECEIVE_SMS',
    'android.permission.READ_CONTACTS',
    'android.permission.WRITE_CONTACTS',
    'android.permission.RECORD_AUDIO',
    'android.permission.CAMERA',
    'android.permission.ACCESS_FINE_LOCATION',
    'android.permission.ACCESS_COARSE_LOCATION',
    'android.permission.CALL_PHONE',
    'android.permission.READ_CALL_LOG',
    'android.permission.WRITE_CALL_LOG',
    'android.permission.SYSTEM_ALERT_WINDOW',
    'android.permission.WRITE_EXTERNAL_STORAGE',
    'android.permission.READ_EXTERNAL_STORAGE',
    'android.permission.GET_ACCOUNTS',
    'android.permission.READ_PHONE_STATE',
    'android.permission.PROCESS_OUTGOING_CALLS'
]

# Permission Thresholds
EXCESSIVE_PERMISSIONS_THRESHOLD = 10
MODERATE_PERMISSIONS_THRESHOLD = 5
HIGH_RISK_PERMISSION_THRESHOLD = 5

# Timeout Settings (in seconds)
UPLOAD_TIMEOUT = 60
SCAN_TIMEOUT = 300

# Logging Configuration
LOG_LEVEL = "INFO"
LOG_FILE = "apk_scanner.log"
