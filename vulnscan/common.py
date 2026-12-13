"""배포용 DB에 담을 'Windows PC에서 흔히 쓰는 소프트웨어' 목록.

빠진 프로그램은 여기에 추가한 뒤 `python -m vulnscan package` 를 다시 실행한다.
"""
import re

from .match import ALIASES, clean_name

# 개인용 PC 프로그램 위주라 벤더의 모든 제품을 담아도 되는 곳
VENDORS = """
hancom ahnlab estsoft bandisoft kakao kakaocorp naver gomlab gretech raonsecure wizvera dreamsecurity
inca_internet tobesoft markany yettiesoft initech softforum unidocs mozilla 7-zip rarlab win.rar videolan
irfanview foxit foxitsoftware
""".split()

# 제품이 많은 벤더는 PC용 제품만 지정
PRODUCTS = {
    "microsoft": """edge_chromium microsoft_edge_(chromium-based) office 365_apps microsoft_365_apps
        microsoft_365_apps_for_enterprise office_long_term_servicing_channel excel word powerpoint outlook access visio
        project onenote publisher teams onedrive visual_studio_code visual_studio visual_studio_2019 visual_studio_2022
        .net .net_framework powershell windows_terminal""",
    "google": "chrome drive earth",
    "adobe": """acrobat acrobat_dc acrobat_reader acrobat_reader_dc photoshop illustrator indesign premiere_pro
        after_effects lightroom creative_cloud creative_cloud_desktop_application bridge media_encoder animate audition""",
    "apple": "itunes icloud",
    "nvidia": "gpu_display_driver gpu_driver geforce_experience nvidia_app",
    "intel": "driver_&_support_assistant graphics_driver",
    "amd": "radeon_software ryzen_master",
    "oracle": "jre jdk vm_virtualbox mysql mysql_server",
    "vmware": "workstation workstation_player player",
    "python": "python",
    "python_software_foundation": "cpython python",
    "valvesoftware": "steam_client",
    "epicgames": "launcher",
    "blizzard": "battle.net",
    "logitech": "options options_plus g_hub",
    "razer": "synapse",
    "dell": "supportassist supportassist_for_home_pcs command_update",
    "hp": "support_assistant",
    "lenovo": "vantage system_update",
    "cisco": "anyconnect_secure_mobility_client secure_client webex_meetings",
    "paloaltonetworks": "globalprotect",
    "fortinet": "forticlient",
    "citrix": "workspace",
    "dropbox": "dropbox",
    "notion": "notion",
    "obsidian": "obsidian",
    "spotify": "spotify",
    "realvnc": "vnc_viewer vnc_server",
    "tightvnc": "tightvnc",
    "uvnc": "ultravnc",
    "nmap": "nmap",
    "sumatrapdfreader": "sumatrapdf",
    "getpaint": "paint.net",
    "dotpdn": "paint.net",
    "inkscape": "inkscape",
    "blender": "blender",
    "handbrake": "handbrake",
    "getsharex": "sharex",
    "greenshot": "greenshot",
    "piriform": "ccleaner",
    "malwarebytes": "malwarebytes",
    "avast": "antivirus free_antivirus",
    "avg": "anti-virus antivirus",
    "voidtools": "everything",
    "daum": "potplayer",
    "codecguide": "k-lite_codec_pack",
}


def pairs():
    """담을 (vendor, product) 조합."""
    listed = {(v, p) for v, names in PRODUCTS.items() for p in names.split()}
    aliased = {tuple(c.split(":", 1)) for _, cpes in ALIASES for c in cpes}
    return listed | aliased


# 국내 PC에 설치되지만 NVD 제품 정보(CPE)가 없어 이름으로만 알 수 있는 프로그램
KR_PC = re.compile(r"anysign|trustpki|wgear|crossuploader|d-bridge|veraport|touchen|nprotect|magicline|delfino|astx|"
                   r"한컴|한글|알약|알집|반디집|곰플레이어|팟플레이어|카카오톡|네이버 ?웨일|"
                   r"thinkwise|vestcert|ondiskplayer|bigfileagent", re.I)


def pc_product(name):
    """국내 권고의 제품명이 PC에 설치해 쓰는 프로그램인가."""
    if KR_PC.search(name):
        return True
    if re.search(r"server|서버|linux|리눅스|android|안드로이드", name, re.I) and not re.search(r"windows|윈도", name, re.I):
        return False
    if re.search(r"for windows|\(windows|forticlient", name, re.I) and not re.search(r"\bIIS\b|server", name, re.I):
        return True
    parts = [clean_name(x) for x in re.split(r"\n|,| 및 ", name)]
    parts += [re.sub(r"^(Microsoft|Adobe|Oracle|VMware) ", "", x) for x in parts]
    return any(rx.search(x) for x in parts if x for rx, _ in ALIASES) or any(
        x in ("Acrobat", "Acrobat Reader", "Acrobat DC", "Acrobat Reader DC", "Acrobat 2024", "Java SE", "Oracle Java SE",
              "Bridge", "Zoom Workplace", "Zoom Rooms", "GeForce") or x.startswith((".NET Framework", "GPU Display Driver"))
        for x in parts)
