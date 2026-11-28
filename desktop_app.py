"""Native local desktop launcher. No automatic sending or remote services."""
import argparse
import json
import os
from pathlib import Path
import sys
import webbrowser

import desktop_core as core
import blackout_brand as brand
import fuck_data_brokers as legacy
import privacy_defense as defense
import privacy_store as security
import regulatory_evidence as regulatory

def main(argv=None):
    parser = argparse.ArgumentParser(description=brand.PRODUCT + " desktop")
    parser.add_argument("--version", action="version", version=brand.PRODUCT + " " + brand.VERSION)
    parser.add_argument("--data-dir", type=Path, help="Private local application directory")
    parser.add_argument("--self-test", action="store_true", help="Packaged offline resource/crypto smoke test")
    parser.add_argument("--gui-smoke", action="store_true", help="Open and close a fixture window; no real user data")
    args = parser.parse_args(argv)
    if args.self_test:
        core.self_test()
        return 0
    if args.gui_smoke:
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            launch(Path(folder), smoke=True)
        return 0
    if args.data_dir:
        os.environ["FDB_HOME"] = str(args.data_dir.expanduser().resolve())
    launch(defense.data_home())
    return 0

def launch(home, smoke=False):
    import tkinter as tk
    from tkinter import ttk, messagebox, simpledialog, filedialog

    session = core.DesktopSession(home)
    root = tk.Tk()
    root.title(brand.PRODUCT + " | Operations Center")
    mark = tk.PhotoImage(file=str(defense.ROOT / "blackout-mark.png"))
    root.iconphoto(True, mark)
    root.geometry("860x650")
    root.minsize(620, 500)
    style = ttk.Style(root)
    style.configure("Title.TLabel", font=("TkDefaultFont", 20, "bold"))
    style.configure("Heading.TLabel", font=("TkDefaultFont", 12, "bold"))
    panel = ttk.Frame(root, padding=24)
    panel.pack(fill="both", expand=True)
    brand_header = ttk.Frame(panel)
    brand_header.pack(fill="x", pady=(0, 14))
    mark_small = mark.subsample(2, 2)
    ttk.Label(brand_header, image=mark_small).pack(side="left", padx=(0, 12))
    wordmark = ttk.Frame(brand_header)
    wordmark.pack(side="left", fill="x", expand=True)
    ttk.Label(wordmark, text=brand.PUBLISHER.upper(), style="Heading.TLabel").pack(anchor="w")
    ttk.Label(wordmark, text=brand.PRODUCT, style="Title.TLabel").pack(anchor="w")
    ttk.Label(wordmark, text=brand.TAGLINE + "  |  v" + brand.VERSION).pack(anchor="w")
    ttk.Label(panel, text="Local desktop • Human controlled • No automatic filing or sending").pack(anchor="w", pady=(0, 12))
    status = tk.StringVar(value="Locked")
    ttk.Label(panel, textvariable=status, wraplength=760, justify="left").pack(anchor="w", pady=(0, 12))
    unlocked_buttons = []
    children = set()
    timer = None
    scheduled_minutes = 60
    seen_alerts = set()
    interval = tk.StringVar(value="60")
    schedule_on = tk.BooleanVar(value=False)

    def error(exc):
        # Do not echo arbitrary file paths, reply bodies, or traceback text.
        if isinstance(exc, (security.SecurityError, legacy.Oops, ValueError)):
            messagebox.showerror("Action not completed", str(exc), parent=root)
        else:
            messagebox.showerror("Action not completed", "Local operation failed. Check private files, permissions and application setup.", parent=root)

    def safe(fn):
        def action():
            try:
                fn()
            except Exception as exc:
                error(exc)
        return action

    def button(parent, label, action, private=True):
        b = ttk.Button(parent, text=label, command=safe(action))
        b.pack(fill="x", pady=3)
        if private:
            unlocked_buttons.append(b)
        return b

    def refresh():
        if not session.unlocked:
            status.set("Locked • No dashboard session or scheduled checks running")
        else:
            info = session.summary()
            status.set(("Encrypted vault unlocked" if info["vaulted"] else "Legacy mode — identity state is not encrypted") +
                       "\nProfile: " + ("configured" if info["profile_ready"] else "not configured") +
                       "   |   Local directory: " + str(info["brokers"]) +
                       "   |   Requests: " + str(info["requests"]) +
                       "\nPending CPEMS alerts: " + str(info["alerts"]) +
                       "   |   Last check: " + (info["last_run"] or "not run"))
        for b in unlocked_buttons:
            b.configure(state="normal" if session.unlocked else "disabled")

    def close_windows():
        for child in list(children):
            if child.winfo_exists():
                child.destroy()
        children.clear()

    def cancel_schedule():
        nonlocal timer
        if timer is not None:
            root.after_cancel(timer)
            timer = None
        schedule_on.set(False)

    def lock():
        cancel_schedule()
        close_windows()
        session.lock()
        seen_alerts.clear()
        refresh()

    def unlock():
        if session.unlocked:
            return
        phrase = None
        if session.vaulted():
            phrase = simpledialog.askstring("Unlock vault", "Vault passphrase", show="*", parent=root)
            if phrase is None:
                return
        try:
            session.unlock(phrase)
        finally:
            phrase = None
        if session.migration_needed():
            if not messagebox.askyesno('Metadata migration', 'Existing exposure/monitoring data needs encryption. Close all other app versions and protect a backup first. Migrate now? Earlier plaintext copies are not securely erased.', parent=root):
                lock()
                return
            try:
                session.migrate_metadata()
            except Exception:
                lock()
                raise
        refresh()
        if not session.summary()["profile_ready"]:
            setup()

    def window(title):
        child = tk.Toplevel(root)
        child.title(title)
        child.geometry("720x540")
        children.add(child)
        def close():
            children.discard(child)
            child.destroy()
        child.protocol("WM_DELETE_WINDOW", close)
        return child

    def show(title, value):
        child = window(title)
        ttk.Label(child, text="Private local view — review before copying or sharing").pack(anchor="w", padx=12, pady=8)
        text = tk.Text(child, wrap="word", padx=10, pady=10)
        scroll = ttk.Scrollbar(child, command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        text.insert("1.0", value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=True))
        text.configure(state="disabled")

    def setup():
        child = window("First-run setup / edit profile")
        profile = session.state().get("profile") or {}
        fields = {}
        form = ttk.Frame(child, padding=20)
        form.pack(fill="both", expand=True)
        ttk.Label(form, text="Your own identity only. No street address, birth date or ID document.",
                  wraplength=650).pack(anchor="w", pady=(0, 10))
        for key, label in (("name","Full legal name"),("email","Email"),("email2","Optional second email"),
                           ("city","City"),("region","State / region"),("country","Country")):
            ttk.Label(form, text=label).pack(anchor="w")
            field = ttk.Entry(form)
            field.insert(0, profile.get(key, ""))
            field.pack(fill="x", pady=(0, 5))
            fields[key] = field
        ttk.Label(form, text="Applicable privacy framework (choose your residence)").pack(anchor="w")
        labels = {value[0]: key for key, value in legacy.PLACES.items()}
        place = ttk.Combobox(form, state="readonly", values=list(labels))
        if profile.get("place") in legacy.PLACES:
            place.set(legacy.PLACES[profile["place"]][0])
        place.pack(fill="x", pady=(0, 10))
        def save():
            session.setup(place=labels.get(place.get(), ""), **{k:v.get() for k,v in fields.items()})
            close_windows()
            refresh()
            messagebox.showinfo("Setup complete", "Bundled public directory imported locally. No requests sent.", parent=root)
        button(form, "Save profile and import bundled directory", save, private=False)

    def enable_vault():
        if session.vaulted():
            messagebox.showinfo("Vault", "Vault already enabled.", parent=root)
            return
        if not messagebox.askyesno("Enable vault", "Encrypt identity state and new drafts? Existing copies are not erased. Existing metadata migration will be offered at next unlock. Move old outbox files to protected storage first. There is no passphrase recovery.", parent=root):
            return
        one = simpledialog.askstring("Vault", "Unique passphrase (12+ characters)", show="*", parent=root)
        if one is None:
            return
        two = simpledialog.askstring("Vault", "Repeat passphrase", show="*", parent=root)
        if one != two:
            raise ValueError("Passphrases did not match")
        try:
            session.enable_vault(one)
        finally:
            one = two = None
        lock()
        messagebox.showinfo("Vault enabled", "Unlock again to continue.", parent=root)

    def backup():
        name = simpledialog.askstring("Encrypted backup", "Backup name (letters, numbers, hyphens)", parent=root)
        if name:
            session.backup(name)
            messagebox.showinfo("Backup", "Encrypted state backup saved in vault-backups. It does not include exposure databases or drafts.", parent=root)

    def full_backup():
        name = simpledialog.askstring('Encrypted recovery snapshot', 'Backup name (letters, numbers, hyphens)', parent=root)
        if name:
            session.full_backup(name)
            messagebox.showinfo('Backup', 'Encrypted recovery snapshot saved in vault-backups. Includes state, encrypted metadata and encrypted outbox; excludes plaintext exports.', parent=root)

    def dashboard():
        url = session.start_dashboard()
        if not webbrowser.open(url):
            show("Local dashboard URL", url + "\nOpen manually in your browser. Close the tab when locking.")

    def run_monitor():
        session.monitor()
        refresh()
        pending = session.alerts()
        ids = {a["id"] for a in pending["alerts"]}
        new = ids - seen_alerts
        seen_alerts.intersection_update(ids)
        seen_alerts.update(ids)
        if new:
            messagebox.showinfo("Local privacy alerts", str(len(new)) + " newly displayed pending alerts. Review them in the Operations Center.", parent=root)

    def schedule_tick():
        nonlocal timer
        timer = None
        if not session.unlocked or not schedule_on.get():
            return
        try:
            run_monitor()
        except Exception as exc:
            cancel_schedule()
            error(exc)
            return
        if session.unlocked and schedule_on.get():
            timer = root.after(scheduled_minutes * 60000, schedule_tick)

    def configure_schedule():
        nonlocal timer, scheduled_minutes
        if not schedule_on.get():
            cancel_schedule()
            return
        try:
            minutes = int(interval.get())
            if not 5 <= minutes <= 1440:
                raise ValueError("Choose a monitoring interval between 5 and 1440 minutes")
            if timer is not None:
                root.after_cancel(timer)
            scheduled_minutes = minutes
            timer = root.after(scheduled_minutes * 60000, schedule_tick)
        except (ValueError, tk.TclError):
            cancel_schedule()
            raise ValueError("Choose a monitoring interval between 5 and 1440 minutes")

    def find_broker():
        q = simpledialog.askstring("Find broker", "Broker name or registry ID", parent=root)
        if not q:
            return
        rows = session.brokers(q)
        if not rows:
            messagebox.showinfo("Find broker", "No local matches. Complete setup to import the bundled list.", parent=root)
            return
        child = window("Choose a broker for a local draft")
        ttk.Label(child, text="One selected broker only; no email or form is submitted.").pack(anchor="w", padx=12, pady=8)
        listing = tk.Listbox(child, exportselection=False)
        listing.pack(fill="both", expand=True, padx=12)
        for row in rows:
            listing.insert("end", row["name"] + " | " + row["id"] + (" | skipped" if row["skipped"] else ""))
        def make():
            if not listing.curselection():
                return
            row = rows[listing.curselection()[0]]
            if not messagebox.askyesno("Draft", "Prepare a local privacy request for " + row["name"] + "? Nothing is sent.", parent=child):
                return
            ref = session.prepare_one(row["id"])
            refresh()
            show("Review request " + ref, session.request(ref))
        button(child, "Prepare selected draft", make, private=False)

    def request_view():
        ref = simpledialog.askstring("Request reference", "Enter exact request reference (see Operations Center)", parent=root)
        if ref:
            show("Private request", session.request(ref))

    def mark_sent():
        ref = simpledialog.askstring("Record manual submission", "Enter the exact request reference", parent=root)
        if not ref:
            return
        view = session.request(ref)
        if not messagebox.askyesno("Confirm actual submission", "Confirm you personally submitted this request: " + view["ref"] + ". This starts the tracker clock; nothing is transmitted.", parent=root):
            return
        session.mark_sent(ref)
        refresh()

    def scan():
        if not messagebox.askyesno("Offline evidence", "Analyze lawfully obtained evidence about your own data only? No network search occurs.", parent=root):
            return
        path = filedialog.askopenfilename(title="Select private discovery JSON", filetypes=[("JSON", "*.json")], parent=root)
        if not path:
            return
        results = session.scan(path)
        child = window("Offline discovery candidates")
        text = tk.Text(child, wrap="word")
        text.pack(fill="both", expand=True, padx=12, pady=8)
        text.insert("1.0", json.dumps(results, indent=2, ensure_ascii=True))
        text.configure(state="disabled")
        def record():
            item = simpledialog.askinteger("Candidate", "Item number (review original evidence first)", minvalue=1, maxvalue=len(results), parent=child)
            if item is None:
                return
            result = results[item-1]
            ids = result["broker_ids"]
            broker = None
            if len(ids) > 1:
                broker = simpledialog.askstring("Shared host", "Select exact broker ID: " + ", ".join(ids), parent=child)
                if broker is None:
                    return
            if messagebox.askyesno("Record suspected exposure", "After reviewing your own original evidence, record item " + str(item) + " as suspected only?", parent=child):
                session.record_candidate(results, item, broker)
                refresh()
                messagebox.showinfo("Recorded", "Suspected exposure recorded locally.", parent=child)
        button(child, "Review and record candidate", record, private=False)

    def manual_exposure():
        child = window("Record manually reviewed exposure")
        form = ttk.Frame(child, padding=20)
        form.pack(fill="both", expand=True)
        ttk.Label(form, text="Record only evidence you personally reviewed about your own data. No URL is fetched; only its host is retained.", wraplength=650).pack(anchor="w", pady=(0,12))
        ttk.Label(form, text="Exact broker ID (see Operations Center)").pack(anchor="w")
        broker = ttk.Entry(form)
        broker.pack(fill="x", pady=(0,8))
        ttk.Label(form, text="Exposure state").pack(anchor="w")
        state = ttk.Combobox(form, state="readonly", values=defense.STATES)
        state.pack(fill="x", pady=(0,8))
        ttk.Label(form, text="Evidence type").pack(anchor="w")
        kind = ttk.Combobox(form, state="readonly", values=defense.EVIDENCE_TYPES)
        kind.pack(fill="x", pady=(0,8))
        ttk.Label(form, text="HTTPS evidence URL (hidden input)").pack(anchor="w")
        url = ttk.Entry(form, show="*")
        url.pack(fill="x", pady=(0,8))
        def record():
            if not messagebox.askyesno("Confirm own-data review", "Record this state from evidence you personally reviewed? A verified removal or reappearance requires a manual recheck.", parent=child):
                return
            try:
                session.record_manual(broker.get().strip(), state.get(), kind.get(), url.get().strip())
            finally:
                url.delete(0, "end")
            children.discard(child)
            child.destroy()
            refresh()
            messagebox.showinfo("Recorded", "Exposure history updated locally.", parent=root)
        button(form, "Record reviewed evidence", record, private=False)

    def complaint():
        ref = simpledialog.askstring("Complaint preparation", "Exact request reference (see regulatory review queue)", parent=root)
        if not ref:
            return
        preview = session.complaint(ref)
        child = window("Complaint review — not filed")
        text = tk.Text(child, wrap="word")
        text.pack(fill="both", expand=True, padx=12, pady=8)
        text.insert("1.0", json.dumps(preview, indent=2, ensure_ascii=True))
        text.configure(state="disabled")
        attachments = []
        attachment_count = tk.StringVar(value="No attachments selected")
        ttk.Label(child, textvariable=attachment_count).pack(anchor="w", padx=12)
        def attach():
            if len(attachments) >= regulatory.MAX_ATTACHMENTS:
                raise ValueError("At most eight attachments")
            kind = simpledialog.askstring("Evidence type", "Choose: " + ", ".join(sorted(regulatory.ATTACHMENT_KINDS)), parent=child)
            if kind is None:
                return
            if kind not in regulatory.ATTACHMENT_KINDS:
                raise ValueError("Unsupported evidence type")
            path = filedialog.askopenfilename(title="Select reviewed, redacted evidence", parent=child)
            if path:
                attachments.append(kind + "=" + path)
                attachment_count.set(str(len(attachments)) + " selected files; review originals before export")
        def package():
            if not messagebox.askyesno("Prepare local package", "Create a complaint draft and evidence ZIP with " + str(len(attachments)) + " selected attachments? Review and redact originals; no identity documents or credentials. No complaint is filed.", parent=child):
                return
            result = session.complaint_package(preview, attachments)
            show("Local package created", result)
        button(child, "Attach reviewed evidence", attach, private=False)
        button(child, "Create local complaint package", package, private=False)

    def export():
        name = simpledialog.askstring("Plaintext export", "Exact original filename without .vault suffix", parent=root)
        if not name:
            return
        if messagebox.askyesno("Sensitive export", "Create an unencrypted local copy? Protect it, review before sharing, and delete when no longer needed.", parent=root):
            path = session.export(name)
            show("Plaintext export created", path)

    top = ttk.Frame(panel)
    top.pack(fill="x", pady=(0, 12))
    for label, fn in (("Unlock / start session", unlock), ("Lock / stop dashboard", lock)):
        ttk.Button(top, text=label, command=safe(fn)).pack(side="left", padx=(0, 8))
    grid = ttk.Frame(panel)
    grid.pack(fill="both", expand=True)
    grid.columnconfigure(0, weight=1)
    grid.columnconfigure(1, weight=1)
    left = ttk.LabelFrame(grid, text="Identity & investigation", padding=12)
    right = ttk.LabelFrame(grid, text="Monitoring & escalation", padding=12)
    left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    button(left, "Setup / edit my profile", setup)
    button(left, "Enable encrypted vault", enable_vault)
    button(left, "Encrypted state backup", backup)
    button(left, "Full encrypted recovery snapshot", full_backup)
    button(left, "Open Operations Center", dashboard)
    button(left, "Find broker / prepare a draft", find_broker)
    button(left, "Review a request", request_view)
    button(left, "Record manual submission", mark_sent)
    button(right, "Run CPEMS now", run_monitor)
    button(right, "View pending alerts", lambda: show("CPEMS alerts", session.alerts()))
    button(right, "Offline evidence scan", scan)
    button(right, "Record manual exposure / recheck", manual_exposure)
    button(right, "Prepare regulatory complaint", complaint)
    button(right, "Explicit plaintext vault export", export)
    schedule = ttk.LabelFrame(panel, text="Optional monitoring while open and unlocked", padding=12)
    schedule.pack(fill="x", pady=(12, 0))
    check = ttk.Checkbutton(schedule, text="Run checks every", variable=schedule_on, command=safe(configure_schedule))
    check.pack(side="left")
    entry = ttk.Entry(schedule, textvariable=interval, width=6)
    entry.pack(side="left", padx=6)
    ttk.Label(schedule, text="minutes (5–1440)").pack(side="left")
    apply = ttk.Button(schedule, text="Apply", command=safe(configure_schedule))
    apply.pack(side="left", padx=8)
    unlocked_buttons.extend([check, entry, apply])
    ttk.Label(panel, text="No OS daemon or unattended unlock. Close private browser tabs when locking.",
              wraplength=760).pack(anchor="w", pady=(12,0))
    def close():
        lock()
        root.destroy()
    root.protocol("WM_DELETE_WINDOW", close)
    refresh()
    if smoke:
        root.update_idletasks()
        close()
        return
    root.mainloop()

if __name__ == "__main__":
    raise SystemExit(main())
