
# Відповідність правил сканерів до категорій знахідок

RULE_CATEGORIES = {
    # Androguard
    "dangerous_permission": "Дозволи",
    "debuggable": "Налагодження та резервні копії",
    "allow_backup": "Налагодження та резервні копії",
    "activity_found": "Інформація (не вразливість)",

    # Semgrep
    "weak-ssl-context": "Шифрування та мережа",
    "unencrypted-socket": "Шифрування та мережа",
    "use-of-md5": "Криптографія",

    # MobSF: AndroidManifest.xml
    "manifest:vulnerable_os_version": "Безпека платформи",
    "manifest:has_network_security": "Шифрування та мережа",
    "manifest:app_is_debuggable": "Налагодження та резервні копії",
    "manifest:app_allowbackup": "Налагодження та резервні копії",
    "manifest:exported_intent_filter_exists": "Безпека компонентів Android",
    "manifest:explicitly_exported": "Безпека компонентів Android",

    # MobSF: аналіз коду
    "code:android_logging": "Журналювання та витік даних",
    "code:android_read_write_external": "Зберігання даних",
    "code:android_temp_file": "Зберігання даних",
    "code:android_su_detect": "Безпека платформи",
    "code:android_aar_jar_debug_enabled": "Налагодження та резервні копії",
    "code:android_sql_raw_query": "Ін'єкції",
    "code:android_clipboard_copy": "Журналювання та витік даних",
    "code:android_md5": "Криптографія",

    # Trueseeing: конфігурація Android
    "manifest-debuggable": "Налагодження та резервні копії",
    "manifest-manip-backup": "Налагодження та резервні копії",
    "manifest-cleartext-permitted": "Шифрування та мережа",
    "manifest-manip-activity": "Безпека компонентів Android",
    "manifest-manip-broadcastreceiver": "Безпека компонентів Android",
    "manifest-open-permission": "Дозволи",

    # Trueseeing: безпека коду
    "security-insecure-webview": "Безпека WebView",
    "security-tamperable-webview": "Безпека WebView",
    "security-tls-interception": "Шифрування та мережа",
    "crypto-static-keys": "Криптографія",
    "security-log": "Журналювання та витік даних",
    "security-format-string": "Обробка вхідних даних",
    "security-file-write": "Зберігання даних",
    "security-sharedpref": "Зберігання даних",
    "security-insecure-rooted": "Безпека платформи",
    "detect-obfuscator": "Захист програмного коду",

    # Trueseeing: інформаційні знахідки
    "detect-library": "Інформація (не вразливість)",
    "detect-reflection": "Інформація (не вразливість)",
    "detect-url": "Інформація (не вразливість)",
    "nat-detect-urls": "Інформація (не вразливість)",
}


def get_category(rule: str) -> str:
    """Повертає категорію знахідки за ідентифікатором правила."""

    if not isinstance(rule, str):
        return "Інше"

    rule = rule.strip().lower()

    return RULE_CATEGORIES.get(rule, "Інше")
