"""더블클릭하면 바로 점검하고 대시보드를 여는 작은 창."""
import os
import queue
import threading
import tkinter as tk
from tkinter import ttk

from . import db, inventory, match, report, updater


def run_check(progress=lambda msg: None):
    """점검 후 (대시보드 경로, 결과) 를 돌려준다."""
    try:
        if updater.site_url():
            progress("최신 취약점 정보가 있는지 확인하고 있습니다…")
            updater.update(progress=progress)
    except Exception as e:  # 인터넷이 없어도 가진 DB로 점검한다
        progress(f"갱신하지 못해 기존 정보로 점검합니다. ({e})")
    if not db.DEFAULT_DB.exists():
        raise RuntimeError("취약점 DB(data\\vuln.db)가 없습니다.\n압축 파일을 모두 풀고, 풀린 폴더에서 다시 실행해 주세요.")
    con = db.connect()
    try:
        if not db.stats(con)["cve"]:
            raise RuntimeError("취약점 DB가 비어 있어 점검하지 않았습니다.")
        progress("설치된 프로그램을 확인하고 있습니다…")
        programs = inventory.installed_programs()
        progress(f"프로그램 {len(programs)}개를 취약점 정보와 대조하고 있습니다…")
        result = match.scan(con, programs)
        progress("결과를 정리하고 있습니다…")
        return report.write(result, inventory.host_info(), con), result
    finally:
        con.close()


def main():
    root = tk.Tk()
    root.title("PC 보안 점검")
    root.geometry("460x240")
    root.resizable(False, False)
    events, state = queue.Queue(), {"path": None}

    frame = ttk.Frame(root, padding=20)
    frame.pack(fill="both", expand=True)
    title = ttk.Label(frame, text="점검을 시작합니다", font=("Malgun Gothic", 14, "bold"))
    title.pack(anchor="w")
    message = ttk.Label(frame, font=("Malgun Gothic", 10), wraplength=410, justify="left")
    message.pack(anchor="w", pady=(10, 14))
    bar = ttk.Progressbar(frame, mode="indeterminate", length=420)
    bar.pack()
    buttons = ttk.Frame(frame)
    buttons.pack(anchor="w", pady=(18, 0))
    open_btn = ttk.Button(buttons, text="결과 대시보드 열기", command=lambda: os.startfile(state["path"]))
    again_btn = ttk.Button(buttons, text="다시 점검")
    open_btn.pack(side="left", padx=(0, 8))
    again_btn.pack(side="left")

    def start():
        title.config(text="점검 중입니다")
        for b in (open_btn, again_btn):
            b.state(["disabled"])
        bar.start(12)

        def work():
            try:
                events.put(("done", run_check(lambda m: events.put(("progress", m)))))
            except Exception as e:
                events.put(("error", str(e)))

        threading.Thread(target=work, daemon=True).start()

    def finish():
        bar.stop()
        again_btn.state(["!disabled"])

    def pump():
        while not events.empty():
            kind, value = events.get()
            if kind == "progress":
                message.config(text=value)
            elif kind == "error":
                finish()
                title.config(text="점검하지 못했습니다")
                message.config(text=value)
            else:
                finish()
                path, result = value
                state["path"] = path
                open_btn.state(["!disabled"])
                count = sum(p["score"] >= report.URGENT for p in result["programs"])
                title.config(text=f"위험 점수 {result['score']}점 ({match.level(result['score'])})")
                message.config(text=f"지금 업데이트할 프로그램이 {count}개 있습니다. 대시보드에서 권장 버전을 확인하세요."
                               if count else "지금 급하게 조치할 항목은 없습니다.")
                os.startfile(path)
        root.after(100, pump)

    again_btn.config(command=start)
    start()
    pump()
    root.mainloop()
    return 0
