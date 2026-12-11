# -*- coding: utf-8 -*-
"""
HashHound Burp Suite Extension (Jython / Python 2.7 compatible).
Automatically spawns a persistent local `hashhound --worker` over stdin/stdout pipes
(zero open TCP ports, zero manual terminal daemon, zero zombies on Burp exit).

Works in both Burp Suite Community Edition and Burp Suite Professional.
"""

import json
import os
import time

from burp import IBurpExtender, IExtensionStateListener, IHttpListener, ITab
from java.awt import BorderLayout, Color, Dimension, FlowLayout, Font, Toolkit
from java.awt.datatransfer import StringSelection
from java.awt.event import MouseAdapter
from java.io import BufferedReader, BufferedWriter, InputStreamReader, OutputStreamWriter
from java.lang import ProcessBuilder, Throwable
from java.util.concurrent import Executors
from java.util.concurrent.locks import ReentrantLock
from javax.swing import (
    BorderFactory,
    JButton,
    JCheckBox,
    JComboBox,
    JFileChooser,
    JLabel,
    JMenuItem,
    JPanel,
    JPopupMenu,
    JScrollPane,
    JSplitPane,
    JTable,
    JTextArea,
    ListSelectionModel,
    RowFilter,
    SwingConstants,
    SwingUtilities,
)
from javax.swing.table import DefaultTableModel, TableRowSorter


SKIP_CONTENT_PREFIXES = (
    "image/",
    "video/",
    "audio/",
    "font/",
    "text/css",
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
)

SKIP_HEADER_PREFIXES = (
    "user-agent:",
    "server:",
    "date:",
    "accept:",
    "accept-language:",
    "accept-encoding:",
    "content-type:",
    "content-length:",
    "connection:",
    "keep-alive:",
    "cache-control:",
    "pragma:",
    "expires:",
    "etag:",
    "last-modified:",
    "vary:",
    "sec-ch-ua",
    "sec-fetch-",
    "upgrade-insecure-requests:",
    "host:",
    "referer:",
    "origin:",
    "dnt:",
)


def _discover_worker_cmd(ext_file):
    """Find the Python/hashhound binary belonging to this installation's venv or system PATH."""
    here = os.path.dirname(os.path.abspath(ext_file)) if ext_file else os.getcwd()
    # Walk up 1..5 parent directories looking for venv Scripts/python.exe or bin/python
    cur = here
    candidates = []
    for _ in range(5):
        candidates.append(os.path.join(cur, "Scripts", "python.exe"))
        candidates.append(os.path.join(cur, ".venv", "Scripts", "python.exe"))
        candidates.append(os.path.join(cur, "python.exe"))
        candidates.append(os.path.join(cur, "bin", "python3"))
        candidates.append(os.path.join(cur, "bin", "python"))
        candidates.append(os.path.join(cur, ".venv", "bin", "python"))
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent

    for py_path in candidates:
        if os.path.isfile(py_path):
            return [py_path, "-u", "-m", "hashhound.cli", "--worker"]

    # Fallback to hashhound on system PATH
    return ["hashhound", "--worker"]


class _ReadOnlyTableModel(DefaultTableModel):
    def isCellEditable(self, row, col):
        return False


class _NoisyRowFilter(RowFilter):
    def __init__(self, ext):
        self._ext = ext

    def include(self, entry):
        idx = int(entry.getIdentifier())
        if not (0 <= idx < len(self._ext._records)):
            return True
        rec = self._ext._records[idx]
        if rec.get("normalized", "") in self._ext._ignored_values:
            return False
        cid = rec.get("class_id", -1)
        if self._ext._uuid_cb.isSelected() and cid in (0, 1, 10, 26):
            return False
        mode = str(self._ext._show_combo.getSelectedItem())
        if mode == "Secrets & JWTs":
            is_alg_none = any("Unsigned / Truncated 2-part JWT" in n for n in rec.get("notes", []))
            return cid in (25, 28) or is_alg_none
        if mode == "Hashes & KDFs":
            return cid not in (25, 26, 28, 29, 30)
        if mode == "Crackable":
            return rec.get("hashcat_mode", "N/A") != "N/A" or rec.get("john_format", "N/A") != "N/A"
        return True


class _TableMouseListener(MouseAdapter):
    def __init__(self, ext):
        self._ext = ext

    def mousePressed(self, event):
        self._maybe_popup(event)

    def mouseReleased(self, event):
        self._maybe_popup(event)

    def mouseClicked(self, event):
        if event.getClickCount() == 2 and SwingUtilities.isLeftMouseButton(event):
            rec = self._ext._get_selected_record()
            if rec is not None:
                text = self._ext._hashcat_cmd(rec) or rec.get("normalized", "")
                self._ext._copy_to_clipboard(text, "Copied: %s" % text[:64])

    def _maybe_popup(self, event):
        if event.isPopupTrigger():
            row = self._ext._table.rowAtPoint(event.getPoint())
            if row >= 0:
                self._ext._table.setRowSelectionInterval(row, row)
                self._ext._configure_popup_for_selection()
                self._ext._popup.show(event.getComponent(), event.getX(), event.getY())


class BurpExtender(IBurpExtender, IExtensionStateListener, IHttpListener, ITab):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("HashHound")

        self._executor = Executors.newFixedThreadPool(4)
        self._worker_lock = ReentrantLock()
        self._proc = None
        self._proc_in = None
        self._proc_out = None
        self._worker_cmd = _discover_worker_cmd(callbacks.getExtensionFilename())

        self._seen = set()
        self._ignored_values = set()
        self._records = []
        self._last_err_log = 0.0
        self._offline = False

        self._build_ui()
        callbacks.customizeUiComponent(self._root)
        self._banner_panel.setBackground(Color(153, 27, 27))
        self._offline_banner.setForeground(Color(254, 242, 242))
        callbacks.addSuiteTab(self)
        callbacks.registerHttpListener(self)
        callbacks.registerExtensionStateListener(self)

        # Start persistent worker in background so Burp UI loads instantly
        self._executor.submit(self._init_worker_bg)
        print("[HashHound] Extension loaded (pipe worker: %s)" % " ".join(self._worker_cmd))

    def extensionUnloaded(self):
        self._stop_worker()
        self._executor.shutdownNow()
        print("[HashHound] Extension unloaded, worker stopped.")

    def _stop_worker(self):
        self._worker_lock.lock()
        try:
            if self._proc_in is not None:
                try:
                    self._proc_in.close()
                except (Exception, Throwable):
                    pass
                self._proc_in = None
            if self._proc_out is not None:
                try:
                    self._proc_out.close()
                except (Exception, Throwable):
                    pass
                self._proc_out = None
            if self._proc is not None:
                try:
                    self._proc.destroy()
                except (Exception, Throwable):
                    pass
                self._proc = None
        finally:
            self._worker_lock.unlock()

    def _start_worker_locked(self):
        pb = ProcessBuilder(self._worker_cmd)
        env = pb.environment()
        env.put("PYTHONUTF8", "1")
        env.put("PYTHONIOENCODING", "utf-8")
        proc = pb.start()
        self._proc = proc
        self._proc_in = BufferedWriter(OutputStreamWriter(proc.getOutputStream(), "UTF-8"))
        self._proc_out = BufferedReader(InputStreamReader(proc.getInputStream(), "UTF-8"))

    def _worker_call(self, payload_dict):
        line_out = json.dumps(payload_dict)
        self._worker_lock.lock()
        try:
            if self._proc is None or not self._proc.isAlive():
                self._start_worker_locked()
            self._proc_in.write(line_out)
            self._proc_in.newLine()
            self._proc_in.flush()
            resp_line = self._proc_out.readLine()
            if resp_line is None:
                # Worker exited unexpectedly; retry once
                self._start_worker_locked()
                self._proc_in.write(line_out)
                self._proc_in.newLine()
                self._proc_in.flush()
                resp_line = self._proc_out.readLine()
            if resp_line is None:
                raise RuntimeError("Worker returned EOF")
            return json.loads(resp_line)
        finally:
            self._worker_lock.unlock()

    def _init_worker_bg(self):
        try:
            data = self._worker_call({"cmd": "ping"})
            ver = data.get("version", "?")
            self._set_worker_state(False, "Ready: hashhound v%s (pipe)" % ver)
        except (Exception, Throwable) as exc:
            self._set_worker_state(True, "Worker failed to start", str(exc))

    def _build_ui(self):
        self._root = JPanel(BorderLayout())

        # Top toolbar (clean — no Server URL needed!)
        top = JPanel(FlowLayout(FlowLayout.LEFT))

        self._scope_cb = JCheckBox("Only In-Scope", False)
        top.add(self._scope_cb)

        self._uuid_cb = JCheckBox("Hide Noisy (UUID/8-16Hex/DES)", True, actionPerformed=self._on_filter_toggle)
        top.add(self._uuid_cb)

        top.add(JLabel("Show:"))
        self._show_combo = JComboBox(["All", "Secrets & JWTs", "Hashes & KDFs", "Crackable"])
        self._show_combo.addActionListener(self._on_filter_toggle)
        top.add(self._show_combo)

        restart_btn = JButton("Restart Worker", actionPerformed=self._on_restart_worker)
        top.add(restart_btn)

        export_btn = JButton("Export JSONL", actionPerformed=self._on_export_jsonl)
        top.add(export_btn)

        clear_btn = JButton("Clear", actionPerformed=self._on_clear)
        top.add(clear_btn)

        self._status_lbl = JLabel("Starting worker...")
        top.add(self._status_lbl)

        # Auto-hiding full-width error banner (only shown if worker fails to start)
        self._offline_banner = JLabel(
            "  [!] HashHound worker failed to start -- check that hashhound-ai is installed in Python",
            SwingConstants.LEFT,
        )
        self._offline_banner.setFont(Font("SansSerif", Font.BOLD, 12))
        self._offline_banner.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10))
        self._banner_panel = JPanel(BorderLayout())
        self._banner_panel.setOpaque(True)
        self._banner_panel.add(self._offline_banner, BorderLayout.CENTER)
        self._banner_panel.setVisible(False)

        north = JPanel(BorderLayout())
        north.add(top, BorderLayout.NORTH)
        north.add(self._banner_panel, BorderLayout.SOUTH)
        self._root.add(north, BorderLayout.NORTH)

        # Findings table
        cols = ["#", "Time", "URL", "Type", "Conf", "Hashcat", "John", "Finding"]
        self._model = _ReadOnlyTableModel(cols, 0)
        self._table = JTable(self._model)
        self._table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self._sorter = TableRowSorter(self._model)
        self._sorter.setRowFilter(_NoisyRowFilter(self))
        self._table.setRowSorter(self._sorter)
        self._table.getSelectionModel().addListSelectionListener(self._on_row_select)
        self._table.addMouseListener(_TableMouseListener(self))

        col_widths = [40, 75, 250, 180, 65, 85, 110, 320]
        for idx, w in enumerate(col_widths):
            self._table.getColumnModel().getColumn(idx).setPreferredWidth(w)

        # Right-click context menu (dynamically adapted per row type)
        self._popup = JPopupMenu()
        self._mi_copy_val = JMenuItem("Copy Finding", actionPerformed=self._on_copy_finding)
        self._mi_copy_hc = JMenuItem("Copy Hashcat Command", actionPerformed=self._on_copy_hashcat)
        self._mi_copy_john = JMenuItem("Copy John Command", actionPerformed=self._on_copy_john)
        self._mi_repeater = JMenuItem("Send Request to Repeater", actionPerformed=self._on_send_repeater)
        self._mi_ignore = JMenuItem("Ignore this value (all URLs)", actionPerformed=self._on_ignore_value)
        self._popup.add(self._mi_copy_val)
        self._popup.add(self._mi_copy_hc)
        self._popup.add(self._mi_copy_john)
        self._popup.addSeparator()
        self._popup.add(self._mi_repeater)
        self._popup.add(self._mi_ignore)

        table_scroll = JScrollPane(self._table)

        # Bottom details area
        self._detail = JTextArea(
            "Select a finding above to view paste-and-run Hashcat/John commands and [*] NOTE forensics hints.\n"
            "Right-click any row for actions (Copy, Send to Repeater, Ignore) or double-click to copy."
        )
        self._detail.setEditable(False)
        self._detail.setFont(Font("Monospaced", Font.PLAIN, 12))
        detail_scroll = JScrollPane(self._detail)
        detail_scroll.setMinimumSize(Dimension(400, 130))
        detail_scroll.setPreferredSize(Dimension(900, 180))

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_scroll, detail_scroll)
        split.setResizeWeight(0.68)
        split.setOneTouchExpandable(True)
        self._root.add(split, BorderLayout.CENTER)

    def getTabCaption(self):
        return "HashHound"

    def getUiComponent(self):
        return self._root

    def _set_worker_state(self, offline, status_msg, detail_err=None):
        self._offline = offline
        def _apply():
            if detail_err:
                self._offline_banner.setText("  [!] HashHound worker error: %s" % detail_err[:120])
            self._banner_panel.setVisible(offline)
            self._status_lbl.setText(status_msg)
            self._root.revalidate()
            self._root.repaint()
        SwingUtilities.invokeLater(_apply)

    def _on_restart_worker(self, _event):
        self._status_lbl.setText("Restarting worker...")
        def _restart():
            self._stop_worker()
            self._init_worker_bg()
        self._executor.submit(_restart)

    def _get_selected_record(self):
        view_row = self._table.getSelectedRow()
        if view_row < 0:
            return None
        model_row = self._table.convertRowIndexToModel(view_row)
        if 0 <= model_row < len(self._records):
            return self._records[model_row]
        return None

    def _copy_to_clipboard(self, text, status_msg):
        if not text:
            return
        cb = Toolkit.getDefaultToolkit().getSystemClipboard()
        cb.setContents(StringSelection(text), None)
        self._status_lbl.setText(status_msg)

    def _sh_quote(self, s):
        return "'" + s.replace("'", "'\"'\"'") + "'"

    def _hashcat_cmd(self, rec):
        base_cmd = rec.get("hashcat_cmd", "")
        if not base_cmd:
            return ""
        val = rec.get("normalized", "")
        cmd = base_cmd.replace(" --username ", " ")
        return cmd.replace(" hashes.txt ", " %s " % self._sh_quote(val), 1)

    def _john_cmd(self, rec):
        fmt = rec.get("john_format", "N/A")
        if fmt and fmt != "N/A":
            val = rec.get("normalized", "")
            return "printf '%%s\\n' %s > hash.txt && john --format=%s hash.txt" % (self._sh_quote(val), fmt)
        return ""

    def _on_copy_finding(self, _event):
        rec = self._get_selected_record()
        if rec is not None:
            self._copy_to_clipboard(rec.get("normalized", ""), "Copied finding to clipboard")

    def _on_copy_hashcat(self, _event):
        rec = self._get_selected_record()
        if rec is not None:
            cmd = self._hashcat_cmd(rec)
            if cmd:
                self._copy_to_clipboard(cmd, "Copied Hashcat command to clipboard")

    def _on_copy_john(self, _event):
        rec = self._get_selected_record()
        if rec is not None:
            cmd = self._john_cmd(rec)
            if cmd:
                self._copy_to_clipboard(cmd, "Copied John command to clipboard")

    def _on_send_repeater(self, _event):
        rec = self._get_selected_record()
        if rec is None or not rec.get("_req_bytes") or not rec.get("_service"):
            return
        svc = rec["_service"]
        use_https = svc.getProtocol().lower() == "https"
        self._callbacks.sendToRepeater(svc.getHost(), svc.getPort(), use_https, rec["_req_bytes"], "HashHound")
        self._status_lbl.setText("Sent request to Repeater (%s)" % svc.getHost())

    def _on_export_jsonl(self, _event):
        if not self._records:
            self._status_lbl.setText("Nothing to export")
            return
        chooser = JFileChooser()
        chooser.setDialogTitle("Export HashHound Findings (JSONL)")
        if chooser.showSaveDialog(self._root) == JFileChooser.APPROVE_OPTION:
            path = chooser.getSelectedFile().getAbsolutePath()
            try:
                fh = open(path, "w")
                for rec in self._records:
                    clean = dict((k, v) for k, v in rec.items() if not k.startswith("_"))
                    fh.write(json.dumps(clean) + "\n")
                fh.close()
                self._status_lbl.setText("Exported %d findings -> %s" % (len(self._records), path))
            except Exception as exc:
                self._status_lbl.setText("Export failed: %s" % str(exc))

    def _on_filter_toggle(self, _event):
        self._sorter.setRowFilter(_NoisyRowFilter(self))
        self._status_lbl.setText("Live (%d visible / %d total)" % (self._table.getRowCount(), len(self._records)))

    def _on_ignore_value(self, _event):
        rec = self._get_selected_record()
        if rec is None:
            return
        val = rec.get("normalized", "")
        if val:
            self._ignored_values.add(val)
            self._sorter.setRowFilter(_NoisyRowFilter(self))
            self._status_lbl.setText(
                "Ignored value (%d visible / %d total)" % (self._table.getRowCount(), len(self._records))
            )

    def _on_clear(self, _event):
        self._seen.clear()
        self._ignored_values.clear()
        self._records = []
        self._model.setRowCount(0)
        self._detail.setText("")
        self._status_lbl.setText("Cleared (0 findings)")

    def _configure_popup_for_selection(self):
        rec = self._get_selected_record()
        if rec is None:
            return
        cid = rec.get("class_id", -1)
        is_alg_none = any("Unsigned / Truncated 2-part JWT" in n for n in rec.get("notes", []))
        if cid == 28:
            self._mi_copy_val.setText("Copy Secret")
        elif cid == 25 or is_alg_none:
            self._mi_copy_val.setText("Copy Token")
        elif cid == 29:
            self._mi_copy_val.setText("Copy Fingerprint")
        else:
            self._mi_copy_val.setText("Copy Hash")

        self._mi_copy_hc.setVisible(bool(rec.get("hashcat_cmd")))
        self._mi_copy_john.setVisible(bool(self._john_cmd(rec)))

    def _on_row_select(self, event):
        if event.getValueIsAdjusting():
            return
        rec = self._get_selected_record()
        if rec is None:
            return
        cid = rec.get("class_id", -1)
        val_label = "Secret" if cid == 28 else ("Token" if cid == 25 else "Normalized")
        lines = [
            "URL:         %s" % rec["url"],
            "Type:        %s (%.2f%%)" % (rec["type"], rec["confidence"] * 100.0),
        ]
        hc_cmd = self._hashcat_cmd(rec)
        if hc_cmd:
            lines.append("Hashcat:     %s" % rec["hashcat_mode"])
            lines.append("Hashcat Cmd: %s" % hc_cmd)
        john_cmd = self._john_cmd(rec)
        if john_cmd:
            lines.append("John Cmd:    %s" % john_cmd)
        lines.extend([
            "Entropy:     %.2f bits/char | Length: %d" % (rec["entropy"], rec["length"]),
            "%-12s %s" % (val_label + ":", rec["normalized"]),
        ])
        if rec["input"] != rec["normalized"]:
            lines.append("Raw Input:   %s" % rec["input"])
        if rec.get("notes"):
            lines.append("Notes:")
            for n in rec["notes"]:
                lines.append("  [*] %s" % n)
        self._detail.setText("\n".join(lines))
        self._detail.setCaretPosition(0)

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest:
            return
        req_info = self._helpers.analyzeRequest(messageInfo)
        url_obj = req_info.getUrl()
        if self._scope_cb.isSelected() and not self._callbacks.isInScope(url_obj):
            return

        resp_bytes = messageInfo.getResponse()
        if not resp_bytes:
            return
        resp_info = self._helpers.analyzeResponse(resp_bytes)

        for hdr in resp_info.getHeaders():
            low = hdr.lower()
            if low.startswith("content-type:"):
                ctype = low.split(":", 1)[1].strip()
                if any(ctype.startswith(p) for p in SKIP_CONTENT_PREFIXES):
                    return
                break

        req_bytes = messageInfo.getRequest()
        req_body_off = req_info.getBodyOffset()
        req_body = ""
        if req_bytes and len(req_bytes) > req_body_off:
            req_body = self._helpers.bytesToString(req_bytes[req_body_off:req_body_off + 131072])

        body_offset = resp_info.getBodyOffset()
        resp_body = self._helpers.bytesToString(resp_bytes[body_offset:body_offset + 524288])
        kept_headers = []
        for hdr in list(req_info.getHeaders())[1:] + list(resp_info.getHeaders())[1:]:
            low = hdr.lower()
            if not any(low.startswith(p) for p in SKIP_HEADER_PREFIXES):
                kept_headers.append(hdr)
        scan_blob = "\n".join(kept_headers) + "\n" + req_body + "\n" + resp_body

        url_str = str(url_obj)
        stored_req = req_bytes[:65536] if (req_bytes and len(req_bytes) > 65536) else req_bytes
        http_service = messageInfo.getHttpService()

        def _scan_task():
            try:
                data = self._worker_call({
                    "text": scan_blob,
                    "min_conf": 0.85,
                    "only_hashes": True,
                    "extract": True,
                })
                if self._offline:
                    self._set_worker_state(
                        False,
                        "Live (%d visible / %d total)" % (self._table.getRowCount(), len(self._records)),
                    )
                findings = data.get("findings", [])
                if not findings:
                    return
                now_str = time.strftime("%H:%M:%S")
                for f in findings:
                    dedup_key = (url_str, f.get("normalized", ""))
                    if dedup_key in self._seen:
                        continue
                    self._seen.add(dedup_key)
                    f["url"] = url_str
                    f["time"] = now_str
                    f["_req_bytes"] = stored_req
                    f["_service"] = http_service
                    self._append_finding(f)
            except (Exception, Throwable) as exc:
                self._set_worker_state(True, "Worker error", str(exc))
                now = time.time()
                if now - self._last_err_log >= 15.0:
                    self._last_err_log = now
                    print("[HashHound] Worker error: %s" % str(exc))

        self._executor.submit(_scan_task)

    def _append_finding(self, rec):
        def _update():
            self._records.append(rec)
            idx = len(self._records)
            preview = rec["normalized"]
            if len(preview) > 72:
                preview = preview[:69] + "..."
            display_type = rec["type"]
            if any("Unsigned / Truncated 2-part JWT" in n for n in rec.get("notes", [])):
                display_type = "JWT (alg:none / unsigned!)"
            self._model.addRow([
                idx,
                rec["time"],
                rec["url"],
                display_type,
                "%.1f%%" % (rec["confidence"] * 100.0),
                rec["hashcat_mode"],
                rec.get("john_format", "N/A"),
                preview,
            ])
            self._status_lbl.setText("Live (%d visible / %d total)" % (self._table.getRowCount(), idx))
        SwingUtilities.invokeLater(_update)
