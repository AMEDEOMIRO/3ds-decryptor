"""3DS Decryptor - desktop UI."""
import json
import os
import queue
import sys
import threading
import traceback
from tkinter import filedialog

import customtkinter as ctk

from ctrdecrypt import INPUT_EXTS, is_secondary_volume, DecryptError, KeyError3DS, KeyStore, SeedDB, process

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    HAS_DND = True
except Exception:  # drag and drop is a convenience; browsing still works
    HAS_DND = False

APP_NAME = "3DS Decryptor"
SETTINGS_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "3DSDecryptor")
SETTINGS_FILE = os.path.join(SETTINGS_DIR, "settings.json")
APP_DIR = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))

ACCENT = "#7C5CFF"
ACCENT_HOVER = "#6A4AF0"
OK = "#3DD68C"
ERR = "#FF6B6B"
WARN = ("#B7791F", "#F6C35B")
MUTED = ("gray40", "gray65")
CARD = ("#F3F3F7", "#1E1F26")
BG = ("#FAFAFC", "#14151A")


TERMS = (
    "This tool is for game dumps you made yourself from games you legally own, using keys dumped "
    "from your own 3DS.\n\n"
    "• It includes no games, firmware or Nintendo keys.\n"
    "• You alone are responsible for making sure what you obtain, decrypt and run is legal where you live.\n"
    "• The authors do not condone piracy. Using this tool with illegally obtained material is entirely "
    "your own act and responsibility.\n"
    "• The software is provided \"as is\" with no warranty. The authors accept no liability for any use "
    "or misuse of it.\n"
    "• Not affiliated with or endorsed by Nintendo.\n\n"
    "Full terms: DISCLAIMER.md on the project's GitHub page.\n\n"
    "Click \"I agree\" to accept these terms and continue, or \"Quit\" to close the app."
)


def find_default(names: list[str]) -> str:
    appdata = os.environ.get("APPDATA", "")
    roots = [APP_DIR, SETTINGS_DIR] + [os.path.join(appdata, emu, "sysdata")
                                       for emu in ("Azahar", "Lime3DS", "Citra")]
    for root in roots:
        for n in names:
            p = os.path.join(root, n)
            if os.path.isfile(p):
                return p
    return ""


def load_settings() -> dict:
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_settings(data: dict):
    try:
        os.makedirs(SETTINGS_DIR, exist_ok=True)
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except OSError:
        pass


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


BaseTk = type("BaseTk", (ctk.CTk, TkinterDnD.DnDWrapper), {}) if HAS_DND else ctk.CTk


class QueueItem:
    def __init__(self, app: "App", path: str):
        self.path = path
        self.state = "queued"
        self.frame = ctk.CTkFrame(app.queue_frame, fg_color=CARD, corner_radius=10)
        self.frame.pack(fill="x", padx=4, pady=3)
        self.frame.grid_columnconfigure(0, weight=1)
        name = ctk.CTkLabel(self.frame, text=os.path.basename(path), anchor="w",
                            font=ctk.CTkFont(size=13, weight="bold"))
        name.grid(row=0, column=0, sticky="ew", padx=(12, 6), pady=(8, 0))
        try:
            size = human_size(os.path.getsize(path))
        except OSError:
            size = ""
        self.detail = ctk.CTkLabel(self.frame, text=size, anchor="w", text_color=MUTED,
                                   font=ctk.CTkFont(size=11))
        self.detail.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 8))
        self.status = ctk.CTkLabel(self.frame, text="Queued", text_color=MUTED, width=110, anchor="e")
        self.status.grid(row=0, column=1, rowspan=2, padx=6)
        self.remove = ctk.CTkButton(self.frame, text="✕", width=28, height=28, fg_color="transparent",
                                    hover_color=("gray85", "gray25"), text_color=MUTED,
                                    command=lambda: app.remove_item(self))
        self.remove.grid(row=0, column=2, rowspan=2, padx=(0, 8))

    def set(self, state: str, text: str, color=MUTED, detail: str | None = None):
        self.state = state
        self.status.configure(text=text, text_color=color)
        if detail is not None:
            self.detail.configure(text=detail)


class App(BaseTk):
    def __init__(self):
        super().__init__()
        if HAS_DND:
            self.TkdndVersion = TkinterDnD._require(self)
        ctk.set_appearance_mode("system")
        self.title(APP_NAME)
        self.geometry("900x840")
        self.minsize(760, 720)
        self.configure(fg_color=BG)
        icon = os.path.join(getattr(sys, "_MEIPASS", APP_DIR), "icon.ico")
        if os.path.isfile(icon):
            self.iconbitmap(icon)

        self.items: list[QueueItem] = []
        self.events: queue.Queue = queue.Queue()
        self.worker: threading.Thread | None = None
        settings = load_settings()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # Header
        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 8))
        ctk.CTkLabel(head, text=APP_NAME, font=ctk.CTkFont(size=26, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(head, text="Unzip and decrypt your 3DS game dumps so they run in any emulator.",
                     text_color=MUTED).pack(anchor="w")

        # Drop zone
        drop = ctk.CTkFrame(self, fg_color=CARD, corner_radius=14, border_width=2,
                            border_color=("#D4D0F5", "#34305A"), height=110)
        drop.grid(row=1, column=0, sticky="ew", padx=24, pady=8)
        drop.grid_propagate(False)
        drop.grid_columnconfigure(0, weight=1)
        drop.grid_rowconfigure((0, 1), weight=1)
        hint = ("Drop games or archives here  (.3ds .cci .cia · .zip .7z .rar)" if HAS_DND
                else "Add games or archives  (.3ds .cci .cia · .zip .7z .rar)")
        ctk.CTkLabel(drop, text=hint, font=ctk.CTkFont(size=15, weight="bold")).grid(row=0, column=0, sticky="s")
        ctk.CTkButton(drop, text="Browse files", fg_color=ACCENT, hover_color=ACCENT_HOVER, corner_radius=8,
                      command=self.browse_inputs).grid(row=1, column=0, pady=(6, 0), sticky="n")
        if HAS_DND:
            for w in (drop, *drop.winfo_children()):
                w.drop_target_register(DND_FILES)
                w.dnd_bind("<<Drop>>", self.on_drop)

        # Queue
        self.queue_frame = ctk.CTkScrollableFrame(self, fg_color="transparent", label_text="Queue",
                                                  label_anchor="w", label_fg_color="transparent")
        self.queue_frame.grid(row=2, column=0, sticky="nsew", padx=20, pady=4)
        self.empty = ctk.CTkLabel(self.queue_frame, text="No games added yet.", text_color=MUTED)
        self.empty.pack(pady=24)

        # Settings
        card = ctk.CTkFrame(self, fg_color=CARD, corner_radius=14)
        card.grid(row=3, column=0, sticky="ew", padx=24, pady=8)
        card.grid_columnconfigure(1, weight=1)
        self.keys_var = ctk.StringVar(value=settings.get("keys") or find_default(["aes_keys.txt"]))
        self.seed_var = ctk.StringVar(value=settings.get("seeddb") or find_default(["seeddb.bin"]))
        self.out_var = ctk.StringVar(value=settings.get("output") or
                                     os.path.join(os.path.expanduser("~"), "Documents", "3DS Decrypted"))
        self.pass_var = ctk.StringVar()
        self._row(card, 0, "AES keys", self.keys_var, "aes_keys.txt from your console",
                  lambda: self._pick_file(self.keys_var, [("Key file", "*.txt"), ("All files", "*.*")]))
        self._row(card, 1, "Seed DB", self.seed_var, "seeddb.bin (optional, newer eShop games)",
                  lambda: self._pick_file(self.seed_var, [("Seed database", "*.bin"), ("All files", "*.*")]))
        self._row(card, 2, "Output", self.out_var, "Folder for decrypted games", self._pick_out)
        ctk.CTkLabel(card, text="Password", anchor="w", width=100).grid(row=3, column=0, padx=(16, 8),
                                                                            pady=(4, 14), sticky="w")
        ctk.CTkEntry(card, textvariable=self.pass_var, show="•", placeholder_text="Only for locked archives",
                     corner_radius=8).grid(row=3, column=1, sticky="ew", pady=(4, 14))
        self.keys_status = ctk.CTkLabel(card, text="", text_color=MUTED, font=ctk.CTkFont(size=11), anchor="w")
        self.keys_status.grid(row=4, column=1, columnspan=2, sticky="ew", pady=(0, 10))
        self.keys_status.grid_remove()
        self.keys_var.trace_add("write", lambda *_: self.check_keys())
        self.check_keys()

        # Footer
        foot = ctk.CTkFrame(self, fg_color="transparent")
        foot.grid(row=4, column=0, sticky="ew", padx=24, pady=(4, 6))
        foot.grid_columnconfigure(0, weight=1)
        self.progress = ctk.CTkProgressBar(foot, progress_color=ACCENT, height=8, corner_radius=4)
        self.progress.set(0)
        self.progress.grid(row=0, column=0, columnspan=4, sticky="ew", pady=(0, 8))
        self.status = ctk.CTkLabel(foot, text="Ready", text_color=MUTED, anchor="w")
        self.status.grid(row=1, column=0, sticky="ew")
        ctk.CTkButton(foot, text="Open output", width=110, fg_color="transparent", border_width=1,
                      border_color=("gray70", "gray30"), text_color=("gray10", "gray90"),
                      hover_color=("gray85", "gray25"), command=self.open_output).grid(row=1, column=1, padx=4)
        ctk.CTkButton(foot, text="Clear", width=80, fg_color="transparent", border_width=1,
                      border_color=("gray70", "gray30"), text_color=("gray10", "gray90"),
                      hover_color=("gray85", "gray25"), command=self.clear_finished).grid(row=1, column=2, padx=4)
        self.start_btn = ctk.CTkButton(foot, text="Decrypt all", width=130, fg_color=ACCENT,
                                       hover_color=ACCENT_HOVER, font=ctk.CTkFont(weight="bold"),
                                       command=self.start)
        self.start_btn.grid(row=1, column=3, padx=(4, 0))

        self.log = ctk.CTkTextbox(self, height=80, corner_radius=10, fg_color=CARD,
                                  font=ctk.CTkFont(family="Consolas", size=11))
        self.log.grid(row=5, column=0, sticky="ew", padx=24, pady=(4, 18))
        self.log.configure(state="disabled")

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self.pump)
        if not settings.get("accepted_terms"):
            self.after(200, self.show_terms)

    def show_terms(self):
        """One-time agreement to the usage terms (full text in DISCLAIMER.md)."""
        win = ctk.CTkToplevel(self)
        win.title("Before you start")
        win.geometry("540x430")
        win.resizable(False, False)
        win.transient(self)
        win.configure(fg_color=BG)
        ctk.CTkLabel(win, text="Before you start", font=ctk.CTkFont(size=20, weight="bold")).pack(
            anchor="w", padx=24, pady=(20, 8))
        box = ctk.CTkTextbox(win, wrap="word", fg_color=CARD, corner_radius=10, height=250)
        box.insert("1.0", TERMS)
        box.configure(state="disabled")
        box.pack(fill="both", expand=True, padx=24)
        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(fill="x", padx=24, pady=16)

        def accept():
            save_settings({**load_settings(), "accepted_terms": True})
            win.grab_release()
            win.destroy()

        ctk.CTkButton(row, text="Quit", width=100, fg_color="transparent", border_width=1,
                      border_color=("gray70", "gray30"), text_color=("gray10", "gray90"),
                      hover_color=("gray85", "gray25"), command=self.destroy).pack(side="right", padx=(8, 0))
        ctk.CTkButton(row, text="I agree", width=120, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      command=accept).pack(side="right")
        win.protocol("WM_DELETE_WINDOW", self.destroy)
        win.after(50, win.grab_set)

    # ---- settings rows -------------------------------------------------
    def _row(self, parent, r, label, var, placeholder, command):
        ctk.CTkLabel(parent, text=label, anchor="w", width=100).grid(row=r, column=0, padx=(16, 8),
                                                                     pady=(14 if r == 0 else 4, 4), sticky="w")
        ctk.CTkEntry(parent, textvariable=var, placeholder_text=placeholder, corner_radius=8).grid(
            row=r, column=1, sticky="ew", pady=(14 if r == 0 else 4, 4))
        ctk.CTkButton(parent, text="Browse", width=80, corner_radius=8, fg_color=("gray80", "gray25"),
                      hover_color=("gray72", "gray32"), text_color=("gray10", "gray90"), command=command).grid(
            row=r, column=2, padx=(8, 16), pady=(14 if r == 0 else 4, 4))

    def _pick_file(self, var, types):
        p = filedialog.askopenfilename(filetypes=types)
        if p:
            var.set(os.path.normpath(p))

    def _pick_out(self):
        p = filedialog.askdirectory(initialdir=self.out_var.get() or None)
        if p:
            self.out_var.set(os.path.normpath(p))

    def check_keys(self) -> KeyStore | None:
        path = self.keys_var.get().strip()
        self.keys_status.grid()
        if not path:
            self.keys_status.configure(text="No key file: archives will only be extracted, not decrypted. "
                                            "Add aes_keys.txt from your own 3DS to decrypt.",
                                       text_color=WARN)
            return None
        try:
            ks = KeyStore.load(path)
        except Exception as e:
            self.keys_status.configure(text=f"Can't use key file: {e}", text_color=ERR)
            return None
        self.keys_status.configure(text=f"✓ {ks.summary()}", text_color=OK)
        return ks

    # ---- queue ----------------------------------------------------------
    def add_paths(self, paths):
        known = {os.path.normcase(i.path) for i in self.items}
        added = 0
        for p in paths:
            p = os.path.normpath(p)
            if os.path.isdir(p):
                self.add_paths(os.path.join(p, n) for n in sorted(os.listdir(p)))
                continue
            if (os.path.splitext(p)[1].lower() not in INPUT_EXTS or os.path.normcase(p) in known
                    or is_secondary_volume(p)):
                continue
            self.items.append(QueueItem(self, p))
            known.add(os.path.normcase(p))
            added += 1
        if self.items:
            self.empty.pack_forget()
        if added:
            self.status.configure(text=f"{len(self.items)} file(s) in queue")

    def browse_inputs(self):
        exts = " ".join(f"*{e}" for e in sorted(INPUT_EXTS))
        paths = filedialog.askopenfilenames(filetypes=[("3DS games", exts), ("All files", "*.*")])
        self.add_paths(paths)

    def on_drop(self, event):
        self.add_paths(self.tk.splitlist(event.data))

    def remove_item(self, item: QueueItem):
        if item.state == "working":
            return
        item.frame.destroy()
        self.items.remove(item)
        if not self.items:
            self.empty.pack(pady=24)

    def clear_finished(self):
        for item in [i for i in self.items if i.state in ("done", "error")]:
            self.remove_item(item)

    def open_output(self):
        out = self.out_var.get().strip()
        if out:
            os.makedirs(out, exist_ok=True)
            os.startfile(out)

    # ---- work -----------------------------------------------------------
    def start(self):
        if self.worker and self.worker.is_alive():
            return
        todo = [i for i in self.items if i.state in ("queued", "error")]
        if not todo:
            self.status.configure(text="Add some games first.")
            return
        keys = self.check_keys()
        if not keys and self.keys_var.get().strip():
            self.status.configure(text="The selected key file can't be used: fix it or clear the field.",
                                  text_color=ERR)
            return
        seeddb = None
        seed_path = self.seed_var.get().strip()
        if seed_path:
            try:
                seeddb = SeedDB.load(seed_path)
            except Exception as e:
                self.status.configure(text=f"Can't read seeddb: {e}", text_color=ERR)
                return
        out = self.out_var.get().strip()
        if not out:
            self.status.configure(text="Choose an output folder.", text_color=ERR)
            return
        save_settings({**load_settings(), "keys": self.keys_var.get().strip(), "seeddb": seed_path, "output": out})
        self.start_btn.configure(state="disabled", text="Working…")
        for i in todo:
            i.set("queued", "Queued")
        self.worker = threading.Thread(target=self.run_jobs, daemon=True,
                                       args=(todo, out, keys, seeddb, self.pass_var.get() or None))
        self.worker.start()

    def run_jobs(self, todo, out, keys, seeddb, password):
        ok = 0
        for n, item in enumerate(todo):
            self.events.put(("item", item, "working", "Working…", ACCENT, None))
            self.events.put(("log", f"[{n + 1}/{len(todo)}] {os.path.basename(item.path)}"))

            def on_progress(frac, item=item, n=n):
                self.events.put(("progress", item, frac, (n + frac) / len(todo)))

            try:
                results = process(item.path, out, keys, seeddb, password, on_progress,
                                  lambda msg: self.events.put(("log", msg)))
                names = ", ".join(os.path.basename(r) for r in results)
                self.events.put(("item", item, "done", "✓ Done" if keys else "✓ Extracted", OK, f"→ {names}"))
                ok += 1
            except (DecryptError, KeyError3DS) as e:
                self.events.put(("item", item, "error", "Failed", ERR, str(e)))
                self.events.put(("log", f"  ✗ {e}"))
            except Exception as e:
                self.events.put(("item", item, "error", "Failed", ERR, f"{type(e).__name__}: {e}"))
                self.events.put(("log", traceback.format_exc()))
        self.events.put(("finished", ok, len(todo)))

    def pump(self):
        try:
            while True:
                ev = self.events.get_nowait()
                kind = ev[0]
                if kind == "item":
                    _, item, state, text, color, detail = ev
                    if item in self.items:
                        item.set(state, text, color, detail)
                elif kind == "progress":
                    _, item, frac, overall = ev
                    if item in self.items:
                        item.status.configure(text=f"{frac * 100:.0f}%")
                    self.progress.set(overall)
                    self.status.configure(text=f"Working… {overall * 100:.0f}%", text_color=MUTED)
                elif kind == "log":
                    self.log.configure(state="normal")
                    self.log.insert("end", ev[1] + "\n")
                    self.log.see("end")
                    self.log.configure(state="disabled")
                elif kind == "finished":
                    _, ok, total = ev
                    self.progress.set(1 if ok == total else self.progress.get())
                    color = OK if ok == total else ERR
                    self.status.configure(text=f"Finished: {ok} of {total} decrypted", text_color=color)
                    self.start_btn.configure(state="normal", text="Decrypt all")
        except queue.Empty:
            pass
        self.after(80, self.pump)

    def on_close(self):
        if self.worker and self.worker.is_alive():
            self.status.configure(text="Please wait for the current game to finish.", text_color=ERR)
            return
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
