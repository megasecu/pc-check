"""배포용 DB에 담을 'Windows PC에서 흔히 쓰는 소프트웨어' 목록.

빠진 프로그램은 여기에 추가한 뒤 `python -m vulnscan package` 를 다시 실행한다.
"""
from .match import ALIASES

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
