"""배포용 exe 진입점. 더블클릭하면 바로 점검한다.

--no-window : 창과 브라우저 없이 점검만 한다 (예약 작업, 동작 확인용).
"""
import sys

from vulnscan import gui

if __name__ == "__main__":
    if "--no-window" in sys.argv:
        gui.run_check()
    else:
        gui.main()
