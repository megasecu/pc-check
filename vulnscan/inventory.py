"""레지스트리의 '설치된 프로그램' 목록 읽기 (읽기 전용)."""
import platform

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


def installed_programs():
    import winreg

    views = [(winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
             (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
             (winreg.HKEY_CURRENT_USER, 0)]
    found = {}
    for hive, flag in views:
        try:
            root = winreg.OpenKey(hive, UNINSTALL, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        with root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                try:
                    with winreg.OpenKey(root, winreg.EnumKey(root, i)) as key:
                        def get(name):
                            try:
                                return winreg.QueryValueEx(key, name)[0]
                            except OSError:
                                return ""
                        name = str(get("DisplayName")).strip()
                        # 시스템 구성요소와 업데이트 항목은 제외
                        if not name or get("SystemComponent") == 1 or get("ParentKeyName"):
                            continue
                        item = {"name": name, "version": str(get("DisplayVersion")).strip(),
                                "publisher": str(get("Publisher")).strip()}
                        found[(name, item["version"])] = item
                except OSError:
                    continue
    return sorted(found.values(), key=lambda p: p["name"].lower())


def host_info():
    return {"host": platform.node(), "os": f"{platform.system()} {platform.release()} ({platform.version()})"}
