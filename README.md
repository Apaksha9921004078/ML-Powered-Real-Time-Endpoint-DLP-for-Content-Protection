#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Endpoint DLP + Watermarking + Dashboard + Toasts
(+ USB incidents, Email incidents, Cross-Drive Moves merged from dlp12)

Unchanged core protections:
- Blocks PrintScreen / SnippingTool / GameBar while tagged docs open
- Clipboard: blocks only if copied text looks sensitive OR copied file is sensitive
- Drag & Drop blocked for sensitive files
- Auto-watermark DOCX/PDF (silent)
- Incident-only alerts with cooldown de-dup
- Toast notifications
- NN hook (DistilBERT) + fallback to Naive Bayes

New (from dlp12):
- USB incidents (insert/remove, auto-delete sensitive on USB)
- Cross-drive moves (internal C:/D:/E: only)
- Email incidents (Sent Mail attachments scanning)
"""

import os, io, re, time, json, threading, warnings, smtplib, hashlib, shutil
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr

warnings.filterwarnings("ignore", category=UserWarning)

import pandas as pd, joblib, psutil
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline
from sklearn.feature_extraction.text import TfidfVectorizer

from flask import Flask, jsonify, send_from_directory

# ==== Optional NN classifier (DistilBERT) ====
try:
    import torch
    from transformers import AutoTokenizer, AutoModelForSequenceClassification
    _NN_TOK = AutoTokenizer.from_pretrained("dlp_nn_model")
    _NN_MOD = AutoModelForSequenceClassification.from_pretrained("dlp_nn_model")
    _NN_MOD.eval()
    NN_OK = True
except Exception:
    NN_OK = False

# ==== Watermark deps ====
try:
    from docx import Document
    from docx.oxml import parse_xml
    DOCX_OK = True
except Exception:
    DOCX_OK = False
try:
    from PyPDF2 import PdfReader, PdfWriter
    from reportlab.pdfgen import canvas as rl_canvas
    from reportlab.lib.pagesizes import letter as RL_LETTER
    PDF_OK = True; REPORTLAB_OK = True
except Exception:
    PDF_OK = False; REPORTLAB_OK = False

# ==== Windows protections ====
try:
    import win32con, win32api, win32clipboard
    from PIL import Image
    WIN32_AVAILABLE = True
except Exception:
    WIN32_AVAILABLE = False

# ==== Toast notifications ====
try:
    from win10toast import ToastNotifier
    TOASTER = ToastNotifier()
    TOAST_OK = True
except Exception:
    TOAST_OK = False

# ==== Extra deps for USB/Email/Cross-Drive ====
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    from imap_tools import MailBox
    EXTRA_OK = True
except Exception:
    EXTRA_OK = False

# ==== Flask ====
app = Flask(__name__)
# NEW: always use an absolute path for the alerts log file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app.config['ALERTS_FILE'] = os.path.join(BASE_DIR, 'dlp_alerts.json')
# NEW: force browsers not to cache JSON responses
@app.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp


# ==== Config ====
MODEL_PATH = 'dlp_model.pkl'
DATASET_PATH = "training_data.csv"
ALERT_CLASSES = {"Sensitive", "Confidential", "Internal"}
MONITORED_PATHS_FOR_WIN32 = [r"E:\\Capstone project 2\\Testing"]

# ===== Email / IMAP (replace with your creds) =====
EMAIL_FROM = "revatest152@gmail.com"
EMAIL_PASS = "ytceyscyyncrbkne" # Gmail App Password
EMAIL_TO = "apakshakarwani@gmail.com"
SMTP_SERVER, SMTP_PORT = "smtp.gmail.com", 587
IMAP_SERVER = "imap.gmail.com"

# Drives & file types for cross-drive/USB
# Make G: internal (and not USB) for testing
MONITORED_INTERNAL_DRIVES = ['C:\\','D:\\','E:\\','G:\\']
WHITELISTED_DRIVES       = ['C:\\','D:\\','E:\\','G:\\']
SENSITIVE_EXTS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".csv", ".rtf"}

# Incident filtering & de-dup
INCIDENT_ONLY = True
INCIDENT_EVENTS = {
    "Clipboard Blocked","Screenshot Blocked","Screenshot Tool Blocked",
    "Drag & Drop Blocked","Sensitive File Copied/Created",
    "Sensitive File Moved",
    "USB Inserted","USB Disconnected",
    "AUTO-DELETED on USB","AUTO-DELETE FAILED on USB",
}
INCIDENT_COOLDOWN = {
    "Clipboard Blocked": 10, "Screenshot Blocked": 10, "Screenshot Tool Blocked": 10,
    "Drag & Drop Blocked": 10, "Sensitive File Copied/Created": 60,
    "Sensitive File Moved": 60, "Sensitive File Sent via Email": 60,
    "USB Inserted": 5, "USB Disconnected": 5,
    "AUTO-DELETED on USB": 30, "AUTO-DELETE FAILED on USB": 30,
}
SUPPRESS_EVENTS = {"File Opened", "Watermark Added"}

# ==== Helpers ====
def ts(): return datetime.now().strftime('%Y-%m-%d %H:%M:%S')
def drv(p): return os.path.splitdrive(str(p))[0].upper()     # 'C:'
def has_allowed_ext(p): return os.path.splitext(p)[1].lower() in SENSITIVE_EXTS

# ==== Alert Bus with de-dup ====
class AlertBus(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.queue=[]; self.lock=threading.Lock(); self.last_emit={}; self.running=True

    def _too_soon(self, a):
        key=(a.get('event',''), a.get('file',''), (a.get('detail','') or '').lower())
        now=time.time(); cd=INCIDENT_COOLDOWN.get(a.get('event',''),0)
        last=self.last_emit.get(key,0)
        if cd and now-last<cd: return True
        self.last_emit[key]=now; return False

    def add(self, a):
        e=a.get('event','')
        if e in SUPPRESS_EVENTS: return
        if INCIDENT_ONLY and e not in INCIDENT_EVENTS: return
        if self._too_soon(a): return
        with self.lock: self.queue.append(a)

    def snapshot(self):
        with self.lock: return list(self.queue)

    def flush_now(self):
        with self.lock: batch, self.queue = self.queue, []
        if not batch: return
        with open(app.config['ALERTS_FILE'],'a',encoding='utf-8') as f:
            for a in batch:
                f.write(json.dumps(a, ensure_ascii=False) + "\n")
        # email digest
        try:
            msg=MIMEMultipart(); msg['From']=formataddr(("DLP Monitor",EMAIL_FROM))
            msg['To']=EMAIL_TO; msg['Subject']=f"🚨 {len(batch)} DLP Incident(s)"
            rows=["<tr><th>Time</th><th>Event</th><th>File</th><th>Details</th></tr>"]
            for a in batch:
                rows.append(f"<tr><td>{a['time']}</td><td>{a['event']}</td><td>{a['file']}</td><td>{a['detail']}</td></tr>")
            msg.attach(MIMEText(f"<html><body><table border=1>{''.join(rows)}</table></body></html>", 'html'))
            with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as s:
                s.starttls(); s.login(EMAIL_FROM, EMAIL_PASS); s.sendmail(EMAIL_FROM, EMAIL_TO, msg.as_string())
        except Exception:
            pass

    def run(self):
        while self.running:
            time.sleep(3)
            self.flush_now()

BUS=AlertBus(); BUS.start()

def immediate_alert(event, path, detail, user="N/A"):
    a = {'time': ts(), 'event': event, 'file': path, 'detail': detail, 'user': user}
    BUS.add(a)

    global TOAST_OK
    if TOAST_OK:
        try:
            TOASTER.show_toast(f"🚨 {event}", f"{path} - {detail}", duration=5, threaded=True)
        except Exception as _e:
            TOAST_OK = False

# ==== Classifier ====
def normalize_text(t): return (t or "").lower()
def build_training_corpus():
    if os.path.exists(DATASET_PATH):
        df=pd.read_csv(DATASET_PATH,dtype=str)
        if "text" in df and "label" in df:
            return df["text"].astype(str).tolist(), df["label"].astype(str).tolist()
    return ["sample"],["Public"]

def train_or_load_model():
    if os.path.exists(MODEL_PATH):
        try: return joblib.load(MODEL_PATH)
        except Exception: pass
    X,y=build_training_corpus()
    m=make_pipeline(TfidfVectorizer(analyzer='char_wb', ngram_range=(3,5)), MultinomialNB())
    m.fit(X,y); joblib.dump(m, MODEL_PATH); return m

CLASSIFIER=train_or_load_model()

def classify_text_nn(text):
    if not NN_OK: return None
    with torch.no_grad():
        enc=_NN_TOK(text, truncation=True, padding=True, max_length=256, return_tensors="pt")
        logits=_NN_MOD(**enc).logits
        idx=int(torch.argmax(logits, dim=-1))
        return _NN_MOD.config.id2label[str(idx)] if isinstance(_NN_MOD.config.id2label, dict) else _NN_MOD.config.id2label[idx]

def classify_file(path):
    try: text=open(path,'r',encoding='utf-8',errors='ignore').read()
    except Exception: text=""
    t=normalize_text(text)
    if "confidential" in t: return "Confidential"
    if "internal" in t:     return "Internal"
    if "sensitive" in t:    return "Sensitive"
    nn=classify_text_nn(t)
    if nn: return nn
    try: return CLASSIFIER.predict([t])[0]
    except Exception: return "Public"

# ==== Watermarking (silent) ====
WATERMARK_SUFFIX="_WM"
def ensure_watermarked(p,label):
    f=os.path.basename(p)
    if f.startswith("~$") or f.endswith(f"{WATERMARK_SUFFIX}.docx") or f.endswith(f"{WATERMARK_SUFFIX}.pdf"):
        return None
    ext=os.path.splitext(p)[1].lower()
    if DOCX_OK and ext==".docx":
        try:
            d=Document(p)
            wm = ("""<w:p xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:r>"""
                  """<w:pict xmlns:v="urn:schemas-microsoft-com:vml"><v:shape style="position:absolute;"""
                  """width:468pt;height:720pt;rotation:315" type="#_x0000_t136">"""
                  f"""<v:textpath style='font-family:"Calibri";font-size:48pt' string="{label}"/>"""
                  """</v:shape></v:pict></w:r></w:p>""")
            for s in d.sections: s.header._element.append(parse_xml(wm))
            out=p.replace(".docx", f"{WATERMARK_SUFFIX}.docx"); d.save(out); return out
        except Exception:
            return None
    if PDF_OK and REPORTLAB_OK and ext==".pdf":
        try:
            packet=io.BytesIO(); c=rl_canvas(packet, pagesize=RL_LETTER)
            c.setFont("Helvetica-Bold", 60); c.setFillGray(0.7); c.saveState()
            w,h=RL_LETTER; c.translate(w/2, h/2); c.rotate(45); c.drawCentredString(0,0,label)
            c.restoreState(); c.save(); packet.seek(0)
            wm=PdfReader(packet).pages[0]; r=PdfReader(p); wri=PdfWriter()
            for pg in r.pages: pg.merge_page(wm); wri.add_page(pg)
            out=p.replace(".pdf", f"{WATERMARK_SUFFIX}.pdf")
            with open(out,"wb") as f: wri.write(f)
            return out
        except Exception:
            return None
    return None

# ==== Header/Footer detection for live protections ====
_LABEL_PRIORITY={"Confidential":3,"Internal":2,"Sensitive":1}

def _docx_header_footer_only(path):
    try:
        d=Document(path); parts=[]
        for s in d.sections:
            if s.header: parts.extend([p.text for p in s.header.paragraphs])
            if s.footer: parts.extend([p.text for p in s.footer.paragraphs])
        return "\n".join(parts).lower()
    except Exception:
        return ""

def header_footer_classification(path):
    if not str(path).lower().endswith(".docx"): return None
    t=_docx_header_footer_only(path)
    if "confidential" in t: return "Confidential"
    if "internal" in t:     return "Internal"
    if "sensitive" in t:    return "Sensitive"
    return None

def _current_hf_label():
    best=None
    for folder in MONITORED_PATHS_FOR_WIN32:
        if not os.path.isdir(folder): continue
        for fname in os.listdir(folder):
            if fname.startswith("~$") or "_WM" in fname: continue
            p=os.path.join(folder,fname)
            if not os.path.isfile(p): continue
            if p.lower().endswith(".docx"):
                lab=header_footer_classification(p)
                if lab in ALERT_CLASSES and (best is None or _LABEL_PRIORITY[lab] > _LABEL_PRIORITY[best]):
                    best=lab
    return best

def _write_black_to_clipboard():
    try:
        img=Image.new("RGB",(1920,1080), color="black")
        output=io.BytesIO(); img.save(output, format="BMP")
        data=output.getvalue()[14:]; output.close()
        win32clipboard.OpenClipboard(); win32clipboard.EmptyClipboard()
        win32clipboard.SetClipboardData(win32con.CF_DIB, data)
        win32clipboard.CloseClipboard()
    except Exception:
        pass

def detect_screenshot_thread():
    if not WIN32_AVAILABLE: return
    while True:
        try:
            lab=_current_hf_label()
            if lab:
                if win32api.GetAsyncKeyState(win32con.VK_SNAPSHOT)&0x8000:
                    immediate_alert("Screenshot Blocked","N/A",f"PrintScreen pressed while {lab} doc open")
                    _write_black_to_clipboard()
                for p in psutil.process_iter(['name']):
                    nm=(p.info.get('name') or '').lower()
                    if nm in ["snippingtool.exe","screenclippinghost.exe","gamebar.exe"]:
                        immediate_alert("Screenshot Tool Blocked","N/A",f"{nm} while {lab} doc open")
                        _write_black_to_clipboard()
                        try: p.kill()
                        except Exception: pass
        except Exception:
            pass
        time.sleep(0.3)

def clear_clipboard_if_sensitive_thread():
    if not WIN32_AVAILABLE: 
        return
    while True:
        try:
            win32clipboard.OpenClipboard()
            block=False; action=None; affected="N/A"

            # If text is copied, block immediately
            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_TEXT):
                block=True; action="Copy/Cut Text"; affected="Clipboard text"

            # If files are copied, block immediately
            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_HDROP):
                files = win32clipboard.GetClipboardData(win32con.CF_HDROP)
                if files:
                    block=True; action="Copy/Cut File"; affected=", ".join([os.path.basename(f) for f in files])

            # Enforce block
            if block:
                win32clipboard.EmptyClipboard()
                immediate_alert("Clipboard Blocked", affected, f"{action} attempt blocked (default policy)")

        except Exception:
            pass
        finally:
            try: win32clipboard.CloseClipboard()
            except Exception: pass
        time.sleep(0.5)

def block_file_drag_drop_thread():
    if not WIN32_AVAILABLE: return
    while True:
        try:
            win32clipboard.OpenClipboard()
            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_HDROP):
                files = win32clipboard.GetClipboardData(win32con.CF_HDROP)
                for f in files:
                    if f.startswith("~$") or "_WM" in f: continue
                    if any(str(f).startswith(p) for p in MONITORED_PATHS_FOR_WIN32):
                        l = header_footer_classification(f) if f.lower().endswith(".docx") else classify_file(f)
                        if l in ALERT_CLASSES:
                            win32clipboard.EmptyClipboard()
                            immediate_alert("Drag & Drop Blocked", os.path.basename(f), f"{l} file drag & drop blocked")
                            ensure_watermarked(f,l); break
        except Exception:
            pass
        finally:
            try: win32clipboard.CloseClipboard()
            except Exception: pass
        time.sleep(0.5)

# =========================
# USB / Email / Cross-Drive
# =========================
INTERNAL_DRIVE_LETTERS = {drv(d) for d in MONITORED_INTERNAL_DRIVES}

def is_noisy_path(p):
    q=os.path.normcase(os.path.normpath(str(p)))
    noisy=[os.path.normcase(x) for x in [
        r"C:\Windows", r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData", r"C:\Users\Public",
        rf"C:\Users\{os.getenv('USERNAME','')}\AppData\Local\Temp",
        rf"C:\Users\{os.getenv('USERNAME','')}\AppData\Local\Microsoft\Windows\Recent",
        rf"C:\Users\{os.getenv('USERNAME','')}\AppData\Local\Google\Chrome\User Data",
    ]]
    return any(q==x or q.startswith(x+os.sep) for x in noisy)

class FingerprintDB:
    """Small content-fingerprint DB to correlate creates/moves across drives."""
    WINDOW = 180
    def __init__(self):
        self.hash_by_path = {}
        self.last_seen = {}
    @staticmethod
    def quick_hash(path, block=1024*1024):
        try:
            h=hashlib.sha256()
            with open(path,'rb') as f: h.update(f.read(block))
            return h.hexdigest()
        except Exception:
            return None
    def note_create_or_modify(self, path):
        h=self.quick_hash(path)
        if not h: return None
        self.hash_by_path[path]=h; self.last_seen[h]=(drv(path), path, time.time()); return h
    def note_delete(self, path):
        h=self.hash_by_path.pop(path, None)
        if h: self.last_seen[h] = (drv(path), path, time.time())
        return h
    def match_move(self, new_path):
        h=self.quick_hash(new_path)
        if not h or h not in self.last_seen: return None
        sdrv,_,t0=self.last_seen[h]
        if time.time()-t0>self.WINDOW: return None
        ddrv=drv(new_path)
        if sdrv!=ddrv and sdrv in INTERNAL_DRIVE_LETTERS and ddrv in INTERNAL_DRIVE_LETTERS:
            return (sdrv,ddrv)
        return None
    def match_copy(self, new_path):
        h=self.quick_hash(new_path)
        if not h: return None
        ddrv=drv(new_path)
        for path,hh in list(self.hash_by_path.items()):
            if hh!=h: continue
            sdrv=drv(path)
            if sdrv!=ddrv and sdrv in INTERNAL_DRIVE_LETTERS and ddrv in INTERNAL_DRIVE_LETTERS:
                return (sdrv,ddrv)
        return None
    def sweep(self):
        cutoff=time.time()-self.WINDOW
        for h,(_,_,t0) in list(self.last_seen.items()):
            if t0<cutoff: self.last_seen.pop(h,None)

FPDB=FingerprintDB()

class RecentIndex:
    WINDOW=600
    def __init__(self): self.by_name={}
    def note(self, path):
        try: self.by_name[os.path.basename(path).lower()] = (drv(path), time.time())
        except Exception: pass
    def guess_src(self, path):
        try:
            name=os.path.basename(path).lower()
            if name not in self.by_name: return None
            sdrv,t0=self.by_name[name]
            if time.time()-t0>self.WINDOW: return None
            ddrv=drv(path)
            if sdrv!=ddrv and sdrv in INTERNAL_DRIVE_LETTERS and ddrv in INTERNAL_DRIVE_LETTERS:
                return (sdrv,ddrv)
        except Exception:
            return None
        return None

RI=RecentIndex()
PENDING_CREATES={}

def process_pending_creates():
    now=time.time(); to_emit=[]
    for p,data in list(PENDING_CREATES.items()):
        if now-data['t0']>=3:
            cls=data.get('cls') or classify_file(p)
            if cls not in ALERT_CLASSES:
                PENDING_CREATES.pop(p,None); continue
            m=FPDB.match_move(p) or FPDB.match_copy(p)
            if not m: m=RI.guess_src(p)
            if m:
                sdrv,ddrv=m
                to_emit.append({'time':ts(),'event':"Sensitive File Moved",'file':p,'detail':f"Moved {sdrv} -> {ddrv} | Class: {cls}"})
            else:
                to_emit.append({'time':ts(),'event':"Sensitive File Copied/Created",'file':p,'detail':f"Class: {cls}"})
            PENDING_CREATES.pop(p,None)
    for a in to_emit: BUS.add(a)

class AccessTracker(threading.Thread):
    """Low-noise 'file opened' tracker; we keep it enabled but alerts are suppressed by SUPPRESS_EVENTS."""
    def __init__(self):
        super().__init__(daemon=True); self.state={}; self.running=True
    def track_if_hf_tagged(self, path):
        if is_noisy_path(path) or not has_allowed_ext(path): return
        label=header_footer_classification(path)
        if label in ALERT_CLASSES:
            try:
                at=os.path.getatime(path)
                s=self.state.get(path,{'last_atime':at,'suppress_until':0.0})
                s['last_atime']=at; self.state[path]=s
                FPDB.note_create_or_modify(path); RI.note(path)
            except Exception: pass
    def run(self):
        while self.running:
            time.sleep(3); now=time.time()
            for p in list(self.state.keys()):
                try:
                    at=os.path.getatime(p); s=self.state[p]
                    if at>s['last_atime']+1e-6:
                        s['last_atime']=at
                        # if wanted, we could emit 'File Opened' here; suppressed anyway
                        FPDB.note_create_or_modify(p); RI.note(p)
                        self.state[p]=s
                except FileNotFoundError:
                    self.state.pop(p,None)
                except Exception:
                    pass

ACCESS=AccessTracker(); ACCESS.start()

# Watchdog handlers for internal drives
class InternalDriveMonitor(FileSystemEventHandler):
    def on_moved(self, event):
        if event.is_directory: return
        p=event.dest_path
        if is_noisy_path(p) or not has_allowed_ext(p): return
        cls=classify_file(p)
        if cls in ALERT_CLASSES:
            sdrv,ddrv=drv(event.src_path), drv(p)
            if sdrv!=ddrv and sdrv in INTERNAL_DRIVE_LETTERS and ddrv in INTERNAL_DRIVE_LETTERS:
                BUS.add({'time':ts(),'event':"Sensitive File Moved",'file':p,'detail':f"Moved {sdrv} -> {ddrv} | Class: {cls}"})
            ACCESS.track_if_hf_tagged(p); FPDB.note_create_or_modify(p); RI.note(p)
    def on_created(self, event):
        if event.is_directory: return
        p=getattr(event,'src_path', getattr(event,'dest_path', None))
        if os.path.basename(p).startswith("~$"): return
        if not p or not os.path.exists(p): return
        if is_noisy_path(p) or not has_allowed_ext(p): return
        PENDING_CREATES[p]={'cls':None,'t0':time.time()}
        ACCESS.track_if_hf_tagged(p); FPDB.note_create_or_modify(p); RI.note(p)
    def on_deleted(self, event):
        if event.is_directory: return
        FPDB.note_delete(event.src_path)
    def on_modified(self, event):
        if event.is_directory: return
        p=event.src_path
        if os.path.exists(p) and not is_noisy_path(p) and has_allowed_ext(p):
            ACCESS.track_if_hf_tagged(p); FPDB.note_create_or_modify(p); RI.note(p)

# USB monitor: delete sensitive files placed/created on USB drives
class USBMonitor(FileSystemEventHandler):
    def __init__(self, root): super().__init__(); self.root=root
    def on_created(self, event):
        if event.is_directory: return
        p=getattr(event,'src_path', getattr(event,'dest_path', None))
        if os.path.basename(p).startswith("~$"): return
        if not p or not os.path.exists(p) or not has_allowed_ext(p): return
        cls=classify_file(p)
        if cls in ALERT_CLASSES:
            try:
                os.remove(p)
                immediate_alert("AUTO-DELETED on USB", p, f"{cls} | Created on USB")
            except Exception as e:
                immediate_alert("AUTO-DELETE FAILED on USB", p, f"{cls} | {e}")
    def on_moved(self, event):
        if event.is_directory: return
        p=event.dest_path
        if not p or not os.path.exists(p) or not has_allowed_ext(p): return
        cls=classify_file(p)
        if cls in ALERT_CLASSES:
            try:
                os.remove(p)
                immediate_alert("AUTO-DELETED on USB", p, f"{cls} | Appeared on USB from {drv(event.src_path)}")
            except Exception as e:
                immediate_alert("AUTO-DELETE FAILED on USB", p, f"{cls} | {e}")

def list_external_drives():
    outs=[]
    for part in psutil.disk_partitions(all=False):
        mp=part.mountpoint
        if mp in WHITELISTED_DRIVES:  # treat as internal
            continue
        # crude removable check
        if ('removable' in part.opts.lower()) or ('cdrom' in part.opts.lower()) or (part.fstype and part.fstype.lower() in ['exfat','fat32','vfat']):
            outs.append(mp)
    return outs

def scan_usb_for_sensitive(drive):
    for root, _, files in os.walk(drive):
        for f in files:
            p=os.path.join(root,f)
            if not has_allowed_ext(p): continue
            cls=classify_file(p)
            if cls in ALERT_CLASSES:
                try:
                    os.remove(p)
                    immediate_alert("AUTO-DELETED on USB", p, f"{cls} | Periodic USB scan")
                except Exception as e:
                    immediate_alert("AUTO-DELETE FAILED on USB", p, f"{cls} | {e}")

# place these globals near other globals
EMAIL_MONITOR_ENABLED = True
EMAIL_FAILS = 0
EMAIL_FAILS_MAX = 3
EMAIL_BACKOFF = 30  # seconds after a failure burst

def poll_email():
    global EMAIL_MONITOR_ENABLED, EMAIL_FAILS
    if not EMAIL_MONITOR_ENABLED:
        return
    try:
        mb = MailBox(IMAP_SERVER)  # SSL by default
        mb.login(EMAIL_FROM, EMAIL_PASS)
        for cand in ("[Gmail]/Sent Mail", "Sent", "Sent Items", "[Gmail]/Sent"):
            try:
                mb.folder.set(cand)
                break
            except Exception:
                continue
        for msg in mb.fetch(limit=50, reverse=True):
            for att in msg.attachments:
                name = att.filename or "attach.bin"
                path = os.path.join("email_attachments", name)
                with open(path, "wb") as f:
                    f.write(att.payload)
                if has_allowed_ext(path):
                    ext = os.path.splitext(path)[1].lower()
                    if ext == ".docx":
                        cls = header_footer_classification(path) or classify_file(path)
                    else:
                        cls = classify_file(path)

                    if cls in ALERT_CLASSES:
                        BUS.add({
                            'time': ts(),
                            'event': "Sensitive File Sent via Email",
                            'file': name,
                            'detail': f"Attachment classified as {cls}"
                        })
                try:
                    os.remove(path)
                except Exception:
                    pass
        mb.logout()
        EMAIL_FAILS = 0  # success resets the counter
    except Exception as e:
        EMAIL_FAILS += 1
        print(f"[!] Email monitor error: {e}")
        if EMAIL_FAILS >= EMAIL_FAILS_MAX:
            # disable until you fix creds, but keep the service alive
            BUS.add({
                'time': ts(),
                'event': "Email Monitor Disabled",
                'file': "N/A",
                'detail': f"Too many IMAP failures ({EMAIL_FAILS}); check credentials/IMAP settings."
            })
            EMAIL_MONITOR_ENABLED = False
        else:
            time.sleep(EMAIL_BACKOFF)


def dlp_monitor_thread():
    if not EXTRA_OK:
        print("[!] USB/Email/Cross-Drive require: watchdog + imap_tools")
        return
    print("🛡️ Real-Time DLP Monitor Running...")
    obs=Observer()
    for d in MONITORED_INTERNAL_DRIVES:
        if os.path.exists(d):
            try:
                obs.schedule(InternalDriveMonitor(), d, recursive=True)
            except Exception:
                from watchdog.observers.polling import PollingObserver
                obs = PollingObserver()
                obs.schedule(InternalDriveMonitor(), d, recursive=True)

    usb_handlers={}
    obs.start()

    # Email watcher (Sent Mail)
    email_tmp='email_attachments'; os.makedirs(email_tmp, exist_ok=True)
    # The poll_email function is now defined globally and used directly.

    # initial USB set
    usb_present=set(list_external_drives())
    for d in list(usb_present):
        try:
            h=USBMonitor(d); obs.schedule(h, d, recursive=True); usb_handlers[d]=h
        except Exception:
            pass

    try:
        while True:
            current=set(list_external_drives())
            # new USBs
            for d in current-usb_present:
                immediate_alert("USB Inserted", d, "External drive attached")
                try:
                    h=USBMonitor(d); obs.schedule(h, d, recursive=True); usb_handlers[d]=h
                except Exception: pass
            # removed USBs
            for d in usb_present-current:
                immediate_alert("USB Disconnected", d, "External drive disconnected")
            usb_present=current
            # periodic USB scan
            for d in current: scan_usb_for_sensitive(d)
            # email poll & pending create processing
            poll_email()
            process_pending_creates(); FPDB.sweep()
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        try: obs.stop(); obs.join()
        except Exception: pass
        shutil.rmtree(email_tmp, ignore_errors=True)

# ==== Dashboard API ====
@app.route('/alerts')
def get_alerts():
    rows = []
    try:
        with open(app.config['ALERTS_FILE'], 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    except FileNotFoundError:
        pass

    # include any not-yet-flushed events currently in memory
    rows += BUS.snapshot()

    # --- build summary counts ---
    total = len(rows)
    cross = sum(1 for r in rows if "Sensitive File Moved" in r.get("event", ""))
    blocks = sum(1 for r in rows if "Screenshot" in r.get("event", "") or "Clipboard" in r.get("event", "") or "Drag & Drop" in r.get("event", ""))
    other = total - (cross + blocks)
    
    # We now also include the user in the row data.
    for r in rows:
        if 'user' not in r:
            r['user'] = "N/A"

    summary = {
        "total": total,
        "cross": cross,
        "blocks": blocks,
        "other": other,
    }

    return jsonify({"rows": rows, "summary": summary})


@app.route('/')
def root(): return send_from_directory('.', 'dashboard.html')

# ==== Main ====
if __name__=="__main__":
    try: os.remove(app.config['ALERTS_FILE'])
    except Exception: pass
    threading.Thread(target=detect_screenshot_thread,daemon=True).start()
    threading.Thread(target=clear_clipboard_if_sensitive_thread,daemon=True).start()
    threading.Thread(target=block_file_drag_drop_thread,daemon=True).start()
    # new: USB / Email / Cross-Drive monitor
    threading.Thread(target=dlp_monitor_thread,daemon=True).start()
    print("🚀 Dashboard API at http://localhost:5051")
    app.run(port=5051, debug=False, use_reloader=False)
