# -*- coding: utf-8 -*-
"""
HashHound Burp Suite Extension (Jython / Python 2.7 compatible).
Passively scans HTTP responses & auth/cookie headers via local `hashhound --serve`
and displays live hash, KDF, JWT, and secret findings in a dedicated Burp tab.

Features:
  - Live Findings table with sorting, deduplication, In-Scope filter, UUID toggle
  - Right-click context menu: Copy Finding, Copy Hashcat Command, Copy John Command, Send to Repeater
  - Double-click row to copy Hashcat command (or secret) to clipboard
  - Bottom Details split-pane showing Hashcat/John commands and [*] NOTE forensics hints
  - One-click Export JSONL button

Works in both Burp Suite Community Edition and Burp Suite Professional.
"""

import json
import time

from burp import IBurpExtender, IExtensionStateListener, IHttpListener, ITab
from java.awt import BorderLayout, Color, Dimension, FlowLayout, Font, Toolkit
from java.awt.datatransfer import StringSelection
from java.awt.event import MouseAdapter
from java.io import BufferedReader, InputStreamReader
from java.lang import Throwable
from java.net import URL
from java.util.concurrent import Executors
from javax.swing import (
    BorderFactory,
    BoxLayout,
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
    JTextField,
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
        self._seen = set()
        self._ignored_values = set()
        self._records = []
        self._last_err_log = 0.0
        self._offline = False

        self._build_ui()
        callbacks.customizeUiComponent(self._root)
        # Apply banner colors AFTER customizeUiComponent so Burp's dark theme doesn't reset them
        self._banner_panel.setBackground(Color(153, 27, 27))
        self._offline_banner.setForeground(Color(254, 242, 242))
        callbacks.addSuiteTab(self)
        callbacks.registerHttpListener(self)
        callbacks.registerExtensionStateListener(self)
        self._on_test_conn(None)

        print("[HashHound] Extension loaded! Start local daemon with: hashhound --serve")

    def extensionUnloaded(self):
        self._executor.shutdownNow()
        print("[HashHound] Extension unloaded, worker pool stopped.")

    def _build_ui(self):
        self._root = JPanel(BorderLayout())

        # Top toolbar
        top = JPanel(FlowLayout(FlowLayout.LEFT))
        top.add(JLabel("Server URL:"))
        self._url_field = JTextField("http://127.0.0.1:8765", 20)
        top.add(self._url_field)

        self._scope_cb = JCheckBox("Only In-Scope", False)
        top.add(self._scope_cb)

        self._uuid_cb = JCheckBox("Hide Noisy (UUID/8-16Hex/DES)", True, actionPerformed=self._on_filter_toggle)
        top.add(self._uuid_cb)

        top.add(JLabel("Show:"))
        self._show_combo = JComboBox(["All", "Secrets & JWTs", "Hashes & KDFs", "Crackable"])
        self._show_combo.addActionListener(self._on_filter_toggle)
        top.add(self._show_combo)

        test_btn = JButton("Test Connection", actionPerformed=self._on_test_conn)
        top.add(test_btn)

        export_btn = JButton("Export JSONL", actionPerformed=self._on_export_jsonl)
        top.add(export_btn)

        clear_btn = JButton("Clear", actionPerformed=self._on_clear)
        top.add(clear_btn)

        self._status_lbl = JLabel("Checking server...")
        top.add(self._status_lbl)

        # Auto-hiding full-width offline warning banner directly below toolbar
        self._offline_banner = JLabel(
            "  [!] HashHound server offline -- start it in your terminal with:  hashhound --serve",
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
            "Select a finding above to view Hashcat/John commands and [*] NOTE forensics hints.\n"
            "Right-click any row for actions (Copy Hashcat/John, Send to Repeater) or double-click to copy."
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
            val = rec.get("normalized", "")
            self._copy_to_clipboard(val, "Copied finding to clipboard")

    def _on_copy_hashcat(self, _event):
        rec = self._get_selected_record()
        if rec is not None:
            cmd = self._hashcat_cmd(rec)
            if cmd:
                self._copy_to_clipboard(cmd, "Copied Hashcat command to clipboard")
            else:
                self._status_lbl.setText("No Hashcat mode for this finding")

    def _on_copy_john(self, _event):
        rec = self._get_selected_record()
        if rec is not None:
            cmd = self._john_cmd(rec)
            if cmd:
                self._copy_to_clipboard(cmd, "Copied John command to clipboard")
            else:
                self._status_lbl.setText("No John format for this finding")

    def _on_send_repeater(self, _event):
        rec = self._get_selected_record()
        if rec is None or not rec.get("_req_bytes") or not rec.get("_service"):
            return
        svc = rec["_service"]
        use_https = svc.getProtocol().lower() == "https"
        self._callbacks.sendToRepeater(
            svc.getHost(),
            svc.getPort(),
            use_https,
            rec["_req_bytes"],
            "HashHound",
        )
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

    def _set_server_state(self, offline, status_msg):
        self._offline = offline
        def _apply():
            self._banner_panel.setVisible(offline)
            self._status_lbl.setText(status_msg)
            self._root.revalidate()
            self._root.repaint()
        SwingUtilities.invokeLater(_apply)

    def _on_test_conn(self, _event):
        base = self._url_field.getText().strip().rstrip("/")
        def _check():
            try:
                resp = self._http_get(base + "/health")
                data = json.loads(resp)
                self._set_server_state(False, "Connected: hashhound v%s" % data.get("version", "?"))
            except (Exception, Throwable):
                self._set_server_state(True, "Server offline")
        self._executor.submit(_check)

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
        base_url = self._url_field.getText().strip().rstrip("/")
        stored_req = req_bytes[:65536] if (req_bytes and len(req_bytes) > 65536) else req_bytes
        http_service = messageInfo.getHttpService()

        def _scan_task():
            try:
                payload = json.dumps({"text": scan_blob, "min_conf": 0.85, "only_hashes": True, "extract": True})
                raw_out = self._http_post(base_url + "/scan", payload)
                data = json.loads(raw_out)
                if self._offline:
                    self._set_server_state(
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
                self._set_server_state(True, "Server offline")
                now = time.time()
                if now - self._last_err_log >= 15.0:
                    self._last_err_log = now
                    print("[HashHound] Server unreachable (%s) -- run: hashhound --serve" % str(exc))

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

    def _http_get(self, url_str):
        conn = URL(url_str).openConnection()
        conn.setRequestMethod("GET")
        conn.setConnectTimeout(2000)
        conn.setReadTimeout(3000)
        return self._read_stream(conn.getInputStream())

    def _http_post(self, url_str, body_str):
        conn = URL(url_str).openConnection()
        conn.setRequestMethod("POST")
        conn.setDoOutput(True)
        conn.setConnectTimeout(2000)
        conn.setReadTimeout(5000)
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
        out = conn.getOutputStream()
        out.write(body_str.encode("utf-8"))
        out.flush()
        out.close()
        return self._read_stream(conn.getInputStream())

    def _read_stream(self, stream):
        reader = BufferedReader(InputStreamReader(stream, "UTF-8"))
        lines = []
        line = reader.readLine()
        while line is not None:
            lines.append(line)
            line = reader.readLine()
        reader.close()
        return "\n".join(lines)
