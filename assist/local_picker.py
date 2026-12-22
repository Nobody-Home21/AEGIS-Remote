"""Local Tk chooser in its own process so sessions can stop while a dialog is open."""
from pathlib import Path
import sys
import tkinter as tk
from tkinter import filedialog

def main():
    if len(sys.argv)!=2 or sys.argv[1] not in ('send','save'):
        raise SystemExit('Specify send or save')
    root=tk.Tk()
    root.withdraw()
    root.attributes('-topmost',True)
    try:
        if sys.argv[1]=='send':
            path=filedialog.askopenfilename(parent=root,title='AEGIS  ·  Select a file to offer')
        else:
            path=filedialog.asksaveasfilename(parent=root,title='AEGIS  ·  Save verified data as a new file',
                                              initialfile='AEGIS-received.download',confirmoverwrite=True)
        if path:
            result=Path(path)
            if not result.is_absolute():raise SystemExit(1)
            sys.stdout.buffer.write(str(result).encode('utf-8'))
    finally:
        root.destroy()

if __name__=='__main__':main()
