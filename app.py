#!/usr/bin/env python3
"""
Phishing Awareness and Training System — Local Python Backend (127.0.0.1:8000)
Supports Oracle Database (--oracle), MySQL (default), or SQLite (--sqlite).
"""

import argparse
import hashlib
import json
import mimetypes
import os
import re
import secrets
import sqlite3
from datetime import datetime
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static" if (BASE_DIR / "static" / "index.html").is_file() else BASE_DIR
SQLITE_PATH = BASE_DIR / "phishing_awareness.db"

SESSIONS: dict[str, dict] = {}
DB_TYPE = "mysql"

COL_MAP = {
    "employeeid": "EmployeeID",
    "firstname": "FirstName",
    "lastname": "LastName",
    "email": "Email",
    "passwordhash": "PasswordHash",
    "role": "Role",
    "accountstatus": "AccountStatus",
    "campaignid": "CampaignID",
    "name": "Name",
    "status": "Status",
    "launchdate": "LaunchDate",
    "templateid": "TemplateID",
    "subject": "Subject",
    "sendername": "SenderName",
    "senderemail": "SenderEmail",
    "content": "Content",
    "templatetype": "TemplateType",
    "messageid": "MessageID",
    "deliveredat": "DeliveredAt",
    "inboxstatus": "InboxStatus",
    "messageactionid": "MessageActionID",
    "actiontype": "ActionType",
    "actionat": "ActionAt",
    "riskscoreid": "RiskScoreID",
    "score": "Score",
    "createdat": "CreatedAt",
    "trainingmoduleid": "TrainingModuleID",
    "title": "Title",
    "assignmentid": "AssignmentID",
    "referralsource": "ReferralSource",
    "assignedat": "AssignedAt",
    "completedat": "CompletedAt",
    "followuptestid": "FollowUpTestID",
    "availabilityrule": "AvailabilityRule",
    "followupresultid": "FollowUpResultID",
    "selectedoption": "SelectedOption",
    "cnt": "cnt",
    "avg_score": "avg_score",
    "templatename": "TemplateName",
    "latestscore": "LatestScore",
    "trainingstatus": "TrainingStatus",
    "baselineaction": "BaselineAction",
    "baselinescore": "BaselineScore",
    "followupscore": "FollowUpScore",
}


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def now_val():
    if DB_TYPE == "sqlite":
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return datetime.now()


class Database:
    """Database wrapper supporting Oracle (--oracle), MySQL (default), and SQLite (--sqlite)."""

    def __init__(self, db_type: str = "mysql"):
        self.db_type = db_type
        if self.db_type == "sqlite":
            self.conn = sqlite3.connect(str(SQLITE_PATH), check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys = ON;")
        elif self.db_type == "oracle":
            import oracledb  # type: ignore

            self.conn = oracledb.connect(
                user=os.environ.get("DB_USER", "system"),
                password=os.environ.get("DB_PASSWORD", ""),
                dsn=os.environ.get("DB_DSN", "127.0.0.1:1521/XEPDB1"),
            )
        else:
            import mysql.connector  # type: ignore

            self.conn = mysql.connector.connect(
                host=os.environ.get("DB_HOST", "127.0.0.1"),
                port=int(os.environ.get("DB_PORT", "3306")),
                user=os.environ.get("DB_USER", "root"),
                password=os.environ.get("DB_PASSWORD", ""),
                database=os.environ.get("DB_NAME", "phishing_awareness"),
                autocommit=False,
            )

    def _q(self, sql: str) -> str:
        if self.db_type == "sqlite":
            return sql.replace("%s", "?")
        if self.db_type == "oracle":
            out = re.sub(r"\bLIMIT\s+1\b", "FETCH FIRST 1 ROWS ONLY", sql, flags=re.IGNORECASE)
            idx = 0
            parts = []
            for ch in out.split("%s"):
                parts.append(ch)
                idx += 1
                parts.append(f":{idx}")
            parts.pop()
            return "".join(parts)
        return sql

    def _normalize_row(self, description, row) -> dict:
        result = {}
        for col_meta, val in zip(description, row):
            raw_name = col_meta[0]
            key = COL_MAP.get(raw_name.lower(), raw_name)
            if hasattr(val, "read"):
                val = val.read()
            result[key] = val
        return result

    def fetchall(self, sql: str, params: tuple = ()) -> list[dict]:
        if self.db_type == "sqlite":
            cur = self.conn.cursor()
            cur.execute(self._q(sql), params)
            rows = [dict(r) for r in cur.fetchall()]
            cur.close()
            return rows
        if self.db_type == "oracle":
            cur = self.conn.cursor()
            cur.execute(self._q(sql), params)
            rows = [self._normalize_row(cur.description, r) for r in cur.fetchall()]
            cur.close()
            return rows
        cur = self.conn.cursor(dictionary=True)
        cur.execute(self._q(sql), params)
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        return rows

    def fetchone(self, sql: str, params: tuple = ()) -> dict | None:
        if self.db_type == "sqlite":
            cur = self.conn.cursor()
            cur.execute(self._q(sql), params)
            row = cur.fetchone()
            cur.close()
            return dict(row) if row else None
        if self.db_type == "oracle":
            cur = self.conn.cursor()
            cur.execute(self._q(sql), params)
            row = cur.fetchone()
            desc = cur.description
            cur.close()
            return self._normalize_row(desc, row) if row else None
        cur = self.conn.cursor(dictionary=True)
        cur.execute(self._q(sql), params)
        row = cur.fetchone()
        cur.close()
        return dict(row) if row else None

    def execute(self, sql: str, params: tuple = (), returning_col: str | None = None) -> int:
        cur = self.conn.cursor()
        if self.db_type == "oracle" and returning_col:
            import oracledb  # type: ignore

            q = self._q(sql)
            out_var = cur.var(oracledb.NUMBER)
            q = f"{q} RETURNING {returning_col} INTO :out_id"
            cur.execute(q, (*params, out_var))
            self.conn.commit()
            val = out_var.getvalue()
            cur.close()
            if isinstance(val, list):
                return int(val[0]) if val else 0
            return int(val or 0)
        cur.execute(self._q(sql), params)
        self.conn.commit()
        last_id = 0 if self.db_type == "oracle" else (cur.lastrowid or 0)
        cur.close()
        return last_id


def init_sqlite_db() -> None:
    """Initializes SQLite tables and seeds 31 accounts + campaign + templates + module."""
    db = Database(db_type="sqlite")
    cur = db.conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS Employee (
          EmployeeID INTEGER PRIMARY KEY AUTOINCREMENT,
          FirstName TEXT NOT NULL,
          LastName TEXT NOT NULL,
          Email TEXT NOT NULL UNIQUE,
          PasswordHash TEXT NOT NULL,
          Role TEXT NOT NULL DEFAULT 'Employee',
          AccountStatus TEXT NOT NULL DEFAULT 'Active'
        );
        CREATE TABLE IF NOT EXISTS Campaign (
          CampaignID INTEGER PRIMARY KEY AUTOINCREMENT,
          Name TEXT NOT NULL,
          Status TEXT NOT NULL DEFAULT 'Draft',
          LaunchDate TEXT NULL
        );
        CREATE TABLE IF NOT EXISTS EmailTemplate (
          TemplateID INTEGER PRIMARY KEY AUTOINCREMENT,
          CampaignID INTEGER NOT NULL,
          Name TEXT NOT NULL,
          Subject TEXT NOT NULL,
          SenderName TEXT NOT NULL,
          SenderEmail TEXT NOT NULL,
          Content TEXT NOT NULL,
          TemplateType TEXT NOT NULL,
          FOREIGN KEY (CampaignID) REFERENCES Campaign(CampaignID) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS SimulatedMessage (
          MessageID INTEGER PRIMARY KEY AUTOINCREMENT,
          EmployeeID INTEGER NOT NULL,
          TemplateID INTEGER NOT NULL,
          DeliveredAt TEXT NOT NULL,
          InboxStatus TEXT NOT NULL DEFAULT 'Unread',
          FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID) ON DELETE CASCADE,
          FOREIGN KEY (TemplateID) REFERENCES EmailTemplate(TemplateID) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS MessageAction (
          MessageActionID INTEGER PRIMARY KEY AUTOINCREMENT,
          EmployeeID INTEGER NOT NULL,
          MessageID INTEGER NOT NULL,
          ActionType TEXT NOT NULL,
          ActionAt TEXT NOT NULL,
          FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID) ON DELETE CASCADE,
          FOREIGN KEY (MessageID) REFERENCES SimulatedMessage(MessageID) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS RiskScore (
          RiskScoreID INTEGER PRIMARY KEY AUTOINCREMENT,
          EmployeeID INTEGER NOT NULL,
          Score INTEGER NOT NULL DEFAULT 0,
          CreatedAt TEXT NOT NULL,
          FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS TrainingModule (
          TrainingModuleID INTEGER PRIMARY KEY AUTOINCREMENT,
          Title TEXT NOT NULL,
          Content TEXT NOT NULL,
          CreatedAt TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS TrainingAssignment (
          AssignmentID INTEGER PRIMARY KEY AUTOINCREMENT,
          EmployeeID INTEGER NOT NULL,
          RiskScoreID INTEGER NOT NULL,
          TrainingModuleID INTEGER NOT NULL,
          Status TEXT NOT NULL DEFAULT 'Assigned',
          ReferralSource TEXT NULL,
          AssignedAt TEXT NOT NULL,
          CompletedAt TEXT NULL,
          FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID) ON DELETE CASCADE,
          FOREIGN KEY (RiskScoreID) REFERENCES RiskScore(RiskScoreID) ON DELETE CASCADE,
          FOREIGN KEY (TrainingModuleID) REFERENCES TrainingModule(TrainingModuleID) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS FollowUpTest (
          FollowUpTestID INTEGER PRIMARY KEY AUTOINCREMENT,
          EmployeeID INTEGER NOT NULL UNIQUE,
          AssignmentID INTEGER NOT NULL UNIQUE,
          Title TEXT NOT NULL,
          Status TEXT NOT NULL DEFAULT 'Locked',
          AvailabilityRule TEXT NOT NULL DEFAULT 'Baseline +50/+100 & Training Completed (1 Attempt)',
          FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID) ON DELETE CASCADE,
          FOREIGN KEY (AssignmentID) REFERENCES TrainingAssignment(AssignmentID) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS FollowUpResult (
          FollowUpResultID INTEGER PRIMARY KEY AUTOINCREMENT,
          EmployeeID INTEGER NOT NULL UNIQUE,
          FollowUpTestID INTEGER NOT NULL UNIQUE,
          SelectedOption TEXT NOT NULL,
          Score INTEGER NOT NULL,
          CompletedAt TEXT NOT NULL,
          FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID) ON DELETE CASCADE,
          FOREIGN KEY (FollowUpTestID) REFERENCES FollowUpTest(FollowUpTestID) ON DELETE CASCADE
        );
        """
    )
    existing = db.fetchone("SELECT COUNT(*) AS cnt FROM Employee")
    if existing and existing["cnt"] == 0:
        pw_hash = hash_password("password123")
        db.execute(
            "INSERT INTO Employee (FirstName, LastName, Email, PasswordHash, Role, AccountStatus) VALUES (%s,%s,%s,%s,%s,%s)",
            ("Security", "Admin", "admin@org.com", pw_hash, "Admin", "Active"),
        )
        employees = [
            ("Alice", "Johnson", "ajohnson@org.com"),
            ("Brian", "Smith", "bsmith@org.com"),
            ("Carla", "Diaz", "cdiaz@org.com"),
            ("David", "Kim", "dkim@org.com"),
            ("Samia", "Rahman", "srahman@org.com"),
            ("Neha", "Patel", "npatel@org.com"),
            ("Marcus", "Lee", "mlee@org.com"),
            ("Elena", "Gomez", "egomez@org.com"),
            ("Noah", "Brown", "nbrown@org.com"),
            ("Priya", "Sharma", "psharma@org.com"),
            ("Lucas", "Miller", "lmiller@org.com"),
            ("Sophia", "Chen", "schen@org.com"),
            ("Ethan", "Davis", "edavis@org.com"),
            ("Maya", "Wilson", "mwilson@org.com"),
            ("Liam", "Taylor", "ltaylor@org.com"),
            ("Ava", "Martinez", "amartinez@org.com"),
            ("Omar", "Hassan", "ohassan@org.com"),
            ("Chloe", "Anderson", "canderson@org.com"),
            ("Daniel", "Thomas", "dthomas@org.com"),
            ("Zara", "Ali", "zali@org.com"),
            ("Henry", "Moore", "hmoore@org.com"),
            ("Grace", "White", "gwhite@org.com"),
            ("Ryan", "Clark", "rclark@org.com"),
            ("Hannah", "Lewis", "hlewis@org.com"),
            ("Julian", "Walker", "jwalker@org.com"),
            ("Nora", "Hall", "nhall@org.com"),
            ("Caleb", "Young", "cyoung@org.com"),
            ("Isla", "King", "iking@org.com"),
            ("Owen", "Scott", "oscott@org.com"),
            ("Mia", "Adams", "madams@org.com"),
        ]
        for first, last, email in employees:
            db.execute(
                "INSERT INTO Employee (FirstName, LastName, Email, PasswordHash, Role, AccountStatus) VALUES (%s,%s,%s,%s,%s,%s)",
                (first, last, email, pw_hash, "Employee", "Active"),
            )
        camp_id = db.execute(
            "INSERT INTO Campaign (Name, Status, LaunchDate) VALUES (%s,%s,%s)",
            ("Baseline Phishing Campaign", "Draft", None),
        )
        db.execute(
            "INSERT INTO EmailTemplate (CampaignID, Name, Subject, SenderName, SenderEmail, Content, TemplateType) VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (
                camp_id,
                "Urgent Password Reset",
                "Action Required: Reset Password",
                "IT Support",
                "support@sim-check.local",
                "Hello,\n\nYour company password expires in 2 hours. Please click the link below to verify and keep your account active.\n\nThank you,\nIT Helpdesk",
                "Phishing",
            ),
        )
        db.execute(
            "INSERT INTO EmailTemplate (CampaignID, Name, Subject, SenderName, SenderEmail, Content, TemplateType) VALUES (%s,%s,%s,%s,%s,%s,%s)",
            (
                camp_id,
                "HR Newsletter",
                "Quarterly Company Newsletter",
                "HR Department",
                "hr@org.com",
                "Hello Team,\n\nHere are this quarter's company updates, upcoming holiday hours, and wellness benefits reminders.\n\nBest regards,\nHuman Resources",
                "Legitimate",
            ),
        )
        db.execute(
            "INSERT INTO TrainingModule (Title, Content, CreatedAt) VALUES (%s,%s,%s)",
            (
                "Phishing Awareness Training Module — Key Security Rules",
                "1. Check the sender email address carefully (e.g., support@sim-check.local vs. your official @org.com domain).\n2. Never click urgent 'Reset Password in 2 Hours' links inside unexpected messages.\n3. Always click [! Report Email] in your inbox when a message looks suspicious.",
                now_val(),
            ),
        )
    db.conn.close()


def get_db() -> Database:
    return Database(db_type=DB_TYPE)


class AppHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass

    def _send_json(self, status: int, data: dict | list, cookie_header: str | None = None) -> None:
        payload = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        if cookie_header:
            self.send_header("Set-Cookie", cookie_header)
        self.end_headers()
        self.wfile.write(payload)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw else {}

    def _current_user(self) -> dict | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        jar.load(raw_cookie)
        morsel = jar.get("pats_session")
        if not morsel:
            return None
        return SESSIONS.get(morsel.value)

    def _require_role(self, role: str | None = None) -> dict | None:
        user = self._current_user()
        if not user:
            self._send_json(401, {"error": "Authentication required."})
            return None
        if role and user["Role"] != role:
            self._send_json(403, {"error": f"{role} access required."})
            return None
        return user

    def _serve_static(self, rel_path: str) -> None:
        target = (STATIC_DIR / rel_path).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            target = STATIC_DIR / "index.html"
        mime, _ = mimetypes.guess_type(str(target))
        content = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{mime or 'text/html'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if not path.startswith("/api/"):
            if path in ("/", "/login", "/training", "/admin", "/employee") or "." not in Path(path).name:
                self._serve_static("index.html")
            else:
                self._serve_static(path.lstrip("/"))
            return

        db = get_db()
        try:
            if path == "/api/me":
                user = self._current_user()
                if not user:
                    self._send_json(401, {"error": "Not signed in."})
                    return
                fresh = db.fetchone(
                    "SELECT EmployeeID, FirstName, LastName, Email, Role, AccountStatus FROM Employee WHERE EmployeeID = %s",
                    (user["EmployeeID"],),
                )
                if not fresh or fresh["AccountStatus"] != "Active":
                    self._send_json(401, {"error": "Account deactivated."})
                    return
                self._send_json(200, {"user": fresh})
                return

            if path == "/api/admin/dashboard":
                if not self._require_role("Admin"):
                    return
                total_emp = db.fetchone("SELECT COUNT(*) AS cnt FROM Employee WHERE Role = 'Employee' AND AccountStatus = 'Active'")
                camp = db.fetchone("SELECT * FROM Campaign ORDER BY CampaignID ASC LIMIT 1")
                assigned = db.fetchone("SELECT COUNT(*) AS cnt FROM TrainingAssignment")
                completed = db.fetchone("SELECT COUNT(*) AS cnt FROM TrainingAssignment WHERE Status = 'Completed'")
                avg_risk = db.fetchone("SELECT AVG(Score) AS avg_score FROM RiskScore")
                ignored = db.fetchall(
                    """
                    SELECT ma.MessageActionID, e.EmployeeID, e.FirstName, e.LastName, et.Name AS TemplateName, ma.ActionAt
                    FROM MessageAction ma
                    JOIN Employee e ON e.EmployeeID = ma.EmployeeID
                    JOIN SimulatedMessage sm ON sm.MessageID = ma.MessageID
                    JOIN EmailTemplate et ON et.TemplateID = sm.TemplateID
                    WHERE ma.ActionType = 'Ignore'
                    ORDER BY ma.ActionAt DESC
                    """
                )
                avg_val = round(float(avg_risk["avg_score"]), 1) if avg_risk and avg_risk["avg_score"] is not None else 0.0
                risk_label = "Low" if avg_val < 25 else ("Medium" if avg_val < 65 else "High")
                self._send_json(
                    200,
                    {
                        "total_employees": total_emp["cnt"] if total_emp else 0,
                        "campaign": camp,
                        "training_assigned": assigned["cnt"] if assigned else 0,
                        "training_completed": completed["cnt"] if completed else 0,
                        "avg_risk_score": avg_val,
                        "risk_label": risk_label,
                        "ignored_alerts": ignored,
                    },
                )
                return

            if path == "/api/admin/employees":
                if not self._require_role("Admin"):
                    return
                q = (qs.get("q", [""])[0] or "").strip().lower()
                rows = db.fetchall(
                    """
                    SELECT e.EmployeeID, e.FirstName, e.LastName, e.Email, e.Role, e.AccountStatus,
                           (SELECT rs.Score FROM RiskScore rs WHERE rs.EmployeeID = e.EmployeeID ORDER BY rs.RiskScoreID DESC LIMIT 1) AS LatestScore,
                           (SELECT ta.Status FROM TrainingAssignment ta WHERE ta.EmployeeID = e.EmployeeID ORDER BY ta.AssignmentID DESC LIMIT 1) AS TrainingStatus
                    FROM Employee e
                    WHERE e.Role = 'Employee'
                    ORDER BY e.EmployeeID ASC
                    """
                )
                if q:
                    rows = [
                        r for r in rows
                        if q in r["FirstName"].lower()
                        or q in r["LastName"].lower()
                        or q in r["Email"].lower()
                        or q in str(r["EmployeeID"])
                    ]
                self._send_json(200, {"employees": rows})
                return

            if path == "/api/admin/templates":
                if not self._require_role("Admin"):
                    return
                rows = db.fetchall("SELECT * FROM EmailTemplate ORDER BY TemplateID ASC")
                self._send_json(200, {"templates": rows})
                return

            if path == "/api/admin/campaign":
                if not self._require_role("Admin"):
                    return
                camp = db.fetchone("SELECT * FROM Campaign ORDER BY CampaignID ASC LIMIT 1")
                templates = db.fetchall("SELECT TemplateID, Name, TemplateType, Subject FROM EmailTemplate ORDER BY TemplateID ASC")
                employees = db.fetchall("SELECT EmployeeID, FirstName, LastName, Email, AccountStatus FROM Employee WHERE Role = 'Employee' ORDER BY EmployeeID ASC")
                self._send_json(200, {"campaign": camp, "templates": templates, "employees": employees})
                return

            if path == "/api/admin/results":
                if not self._require_role("Admin"):
                    return
                rows = db.fetchall(
                    """
                    SELECT e.EmployeeID, e.FirstName, e.LastName, e.Email, e.AccountStatus,
                           (SELECT ma.ActionType || ' (' || et.TemplateType || ')'
                            FROM MessageAction ma
                            JOIN SimulatedMessage sm ON sm.MessageID = ma.MessageID
                            JOIN EmailTemplate et ON et.TemplateID = sm.TemplateID
                            WHERE ma.EmployeeID = e.EmployeeID
                            ORDER BY CASE WHEN et.TemplateType = 'Phishing' THEN 0 ELSE 1 END, ma.MessageActionID DESC
                            LIMIT 1) AS BaselineAction,
                           (SELECT rs.Score FROM RiskScore rs WHERE rs.EmployeeID = e.EmployeeID ORDER BY rs.RiskScoreID DESC LIMIT 1) AS BaselineScore,
                           (SELECT ta.Status FROM TrainingAssignment ta WHERE ta.EmployeeID = e.EmployeeID ORDER BY ta.AssignmentID DESC LIMIT 1) AS TrainingStatus,
                           (SELECT ta.ReferralSource FROM TrainingAssignment ta WHERE ta.EmployeeID = e.EmployeeID ORDER BY ta.AssignmentID DESC LIMIT 1) AS ReferralSource,
                           (SELECT fr.Score FROM FollowUpResult fr WHERE fr.EmployeeID = e.EmployeeID LIMIT 1) AS FollowUpScore
                    FROM Employee e
                    WHERE e.Role = 'Employee'
                    ORDER BY e.EmployeeID ASC
                    """
                )
                b_scores = [r["BaselineScore"] for r in rows if r["BaselineScore"] is not None]
                f_scores = [r["FollowUpScore"] for r in rows if r["FollowUpScore"] is not None]
                avg_b = round(sum(b_scores) / len(b_scores), 1) if b_scores else 0.0
                avg_f = round(sum(f_scores) / len(f_scores), 1) if f_scores else 0.0
                imp = round(((avg_b - avg_f) / avg_b) * 100, 1) if avg_b > 0 and f_scores else 0.0
                self._send_json(
                    200,
                    {
                        "summary": {
                            "total_active": sum(1 for r in rows if r["AccountStatus"] == "Active"),
                            "avg_baseline": avg_b,
                            "avg_followup": avg_f,
                            "improvement_pct": imp,
                        },
                        "results": rows,
                    },
                )
                return

            if path == "/api/employee/inbox":
                user = self._require_role("Employee")
                if not user:
                    return
                msgs = db.fetchall(
                    """
                    SELECT sm.MessageID, sm.DeliveredAt, sm.InboxStatus,
                           et.TemplateID, et.Name, et.Subject, et.SenderName, et.SenderEmail, et.Content, et.TemplateType
                    FROM SimulatedMessage sm
                    JOIN EmailTemplate et ON et.TemplateID = sm.TemplateID
                    WHERE sm.EmployeeID = %s
                    ORDER BY CASE WHEN et.TemplateType = 'Phishing' THEN 0 ELSE 1 END, sm.MessageID ASC
                    """,
                    (user["EmployeeID"],),
                )
                actions = db.fetchall(
                    "SELECT MessageID, ActionType, ActionAt FROM MessageAction WHERE EmployeeID = %s ORDER BY MessageActionID DESC",
                    (user["EmployeeID"],),
                )
                risk = db.fetchone(
                    "SELECT Score FROM RiskScore WHERE EmployeeID = %s ORDER BY RiskScoreID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                self._send_json(
                    200,
                    {
                        "messages": msgs,
                        "actions": actions,
                        "baseline_score": risk["Score"] if risk else None,
                    },
                )
                return

            if path == "/api/employee/training":
                user = self._require_role("Employee")
                if not user:
                    return
                ref_source = (qs.get("from", [""])[0] or "").strip()[:50]
                module = db.fetchone("SELECT * FROM TrainingModule ORDER BY TrainingModuleID ASC LIMIT 1")
                risk = db.fetchone(
                    "SELECT * FROM RiskScore WHERE EmployeeID = %s ORDER BY RiskScoreID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                assign = db.fetchone(
                    "SELECT * FROM TrainingAssignment WHERE EmployeeID = %s ORDER BY AssignmentID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                if ref_source and assign and not assign.get("ReferralSource"):
                    db.execute(
                        "UPDATE TrainingAssignment SET ReferralSource = %s WHERE AssignmentID = %s",
                        (ref_source, assign["AssignmentID"]),
                    )
                    assign["ReferralSource"] = ref_source
                self._send_json(
                    200,
                    {
                        "module": module,
                        "baseline_score": risk["Score"] if risk else None,
                        "assignment": assign,
                        "captured_from": ref_source or (assign["ReferralSource"] if assign else None),
                    },
                )
                return

            if path == "/api/employee/followup":
                user = self._require_role("Employee")
                if not user:
                    return
                assign = db.fetchone(
                    "SELECT * FROM TrainingAssignment WHERE EmployeeID = %s ORDER BY AssignmentID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                test = db.fetchone("SELECT * FROM FollowUpTest WHERE EmployeeID = %s", (user["EmployeeID"],))
                result = db.fetchone("SELECT * FROM FollowUpResult WHERE EmployeeID = %s", (user["EmployeeID"],))
                camp = db.fetchone("SELECT Status FROM Campaign ORDER BY CampaignID ASC LIMIT 1")
                self._send_json(
                    200,
                    {
                        "training_status": assign["Status"] if assign else "Not Assigned",
                        "campaign_status": camp["Status"] if camp else "Draft",
                        "test": test,
                        "result": result,
                    },
                )
                return

            if path == "/api/employee/score":
                user = self._require_role("Employee")
                if not user:
                    return
                risk = db.fetchone(
                    "SELECT Score, CreatedAt FROM RiskScore WHERE EmployeeID = %s ORDER BY RiskScoreID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                assign = db.fetchone(
                    "SELECT Status, ReferralSource, AssignedAt, CompletedAt FROM TrainingAssignment WHERE EmployeeID = %s ORDER BY AssignmentID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                result = db.fetchone(
                    "SELECT SelectedOption, Score, CompletedAt FROM FollowUpResult WHERE EmployeeID = %s",
                    (user["EmployeeID"],),
                )
                phishing_action = db.fetchone(
                    """
                    SELECT ma.ActionType, ma.ActionAt
                    FROM MessageAction ma
                    JOIN SimulatedMessage sm ON sm.MessageID = ma.MessageID
                    JOIN EmailTemplate et ON et.TemplateID = sm.TemplateID
                    WHERE ma.EmployeeID = %s AND et.TemplateType = 'Phishing'
                    ORDER BY ma.MessageActionID DESC LIMIT 1
                    """,
                    (user["EmployeeID"],),
                )
                self._send_json(
                    200,
                    {
                        "baseline_score": risk["Score"] if risk else None,
                        "baseline_action": phishing_action["ActionType"] if phishing_action else None,
                        "training": assign,
                        "followup": result,
                    },
                )
                return

            self._send_json(404, {"error": "Endpoint not found."})
        finally:
            db.conn.close()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json()
        db = get_db()

        try:
            if path == "/api/login":
                email = (body.get("email") or "").strip().lower()
                password = body.get("password") or ""
                if not email or not password:
                    self._send_json(400, {"error": "Email and password are required."})
                    return
                user = db.fetchone("SELECT * FROM Employee WHERE LOWER(Email) = %s", (email,))
                if not user or user["PasswordHash"] != hash_password(password):
                    self._send_json(401, {"error": "Invalid email or password."})
                    return
                if user["AccountStatus"] != "Active":
                    self._send_json(403, {"error": "This account is deactivated. Contact your Security Administrator."})
                    return
                token = secrets.token_hex(24)
                SESSIONS[token] = {
                    "EmployeeID": user["EmployeeID"],
                    "FirstName": user["FirstName"],
                    "LastName": user["LastName"],
                    "Email": user["Email"],
                    "Role": user["Role"],
                }
                self._send_json(
                    200,
                    {"user": SESSIONS[token]},
                    cookie_header=f"pats_session={token}; Path=/; HttpOnly; SameSite=Lax",
                )
                return

            if path == "/api/logout":
                raw_cookie = self.headers.get("Cookie", "")
                if raw_cookie:
                    jar = cookies.SimpleCookie()
                    jar.load(raw_cookie)
                    if "pats_session" in jar:
                        SESSIONS.pop(jar["pats_session"].value, None)
                self._send_json(200, {"ok": True}, cookie_header="pats_session=; Path=/; Max-Age=0")
                return

            if path == "/api/admin/employees":
                if not self._require_role("Admin"):
                    return
                first = (body.get("first_name") or "").strip()
                last = (body.get("last_name") or "").strip()
                email = (body.get("email") or "").strip().lower()
                password = body.get("password") or "password123"
                role = body.get("role") or "Employee"
                status = body.get("status") or "Active"
                if not first or not last or not email:
                    self._send_json(400, {"error": "First name, last name, and email are required."})
                    return
                existing = db.fetchone("SELECT EmployeeID FROM Employee WHERE LOWER(Email) = %s", (email,))
                if existing:
                    self._send_json(409, {"error": "Email already exists."})
                    return
                emp_id = db.execute(
                    "INSERT INTO Employee (FirstName, LastName, Email, PasswordHash, Role, AccountStatus) VALUES (%s,%s,%s,%s,%s,%s)",
                    (first, last, email, hash_password(password), role, status),
                    returning_col="EmployeeID",
                )
                self._send_json(201, {"EmployeeID": emp_id})
                return

            if path == "/api/admin/campaign/launch":
                if not self._require_role("Admin"):
                    return
                camp = db.fetchone("SELECT * FROM Campaign ORDER BY CampaignID ASC LIMIT 1")
                if not camp:
                    self._send_json(404, {"error": "Campaign not found."})
                    return
                templates = db.fetchall("SELECT * FROM EmailTemplate WHERE CampaignID = %s", (camp["CampaignID"],))
                types = {t["TemplateType"] for t in templates}
                if "Legitimate" not in types or "Phishing" not in types:
                    self._send_json(400, {"error": "Both 1 Legitimate and 1 Phishing template are required."})
                    return
                emp_ids = body.get("employee_ids")
                if emp_ids:
                    placeholders = ",".join(["%s"] * len(emp_ids))
                    targets = db.fetchall(
                        f"SELECT EmployeeID FROM Employee WHERE Role = 'Employee' AND AccountStatus = 'Active' AND EmployeeID IN ({placeholders})",
                        tuple(emp_ids),
                    )
                else:
                    targets = db.fetchall("SELECT EmployeeID FROM Employee WHERE Role = 'Employee' AND AccountStatus = 'Active'")
                if not targets:
                    self._send_json(400, {"error": "At least 1 active employee is required."})
                    return
                delivered = 0
                for emp in targets:
                    for tmpl in templates:
                        exists = db.fetchone(
                            "SELECT MessageID FROM SimulatedMessage WHERE EmployeeID = %s AND TemplateID = %s",
                            (emp["EmployeeID"], tmpl["TemplateID"]),
                        )
                        if not exists:
                            db.execute(
                                "INSERT INTO SimulatedMessage (EmployeeID, TemplateID, DeliveredAt, InboxStatus) VALUES (%s,%s,%s,'Unread')",
                                (emp["EmployeeID"], tmpl["TemplateID"], now_val()),
                            )
                            delivered += 1
                db.execute("UPDATE Campaign SET Status = 'Launched', LaunchDate = %s WHERE CampaignID = %s", (now_val(), camp["CampaignID"]))
                self._send_json(200, {"launched": True, "messages_delivered": delivered, "target_employees": len(targets)})
                return

            if path == "/api/admin/campaign/enable-followup":
                if not self._require_role("Admin"):
                    return
                camp = db.fetchone("SELECT * FROM Campaign ORDER BY CampaignID ASC LIMIT 1")
                if not camp:
                    self._send_json(404, {"error": "Campaign not found."})
                    return
                db.execute("UPDATE Campaign SET Status = 'FollowUpEnabled' WHERE CampaignID = %s", (camp["CampaignID"],))
                self._send_json(200, {"enabled": True})
                return

            if path == "/api/employee/message-action":
                user = self._require_role("Employee")
                if not user:
                    return
                msg_id = body.get("message_id")
                action = body.get("action")
                if action not in ("Open", "Click", "Report", "Ignore"):
                    self._send_json(400, {"error": "Invalid action type."})
                    return
                msg = db.fetchone(
                    """
                    SELECT sm.*, et.TemplateType
                    FROM SimulatedMessage sm
                    JOIN EmailTemplate et ON et.TemplateID = sm.TemplateID
                    WHERE sm.MessageID = %s AND sm.EmployeeID = %s
                    """,
                    (msg_id, user["EmployeeID"]),
                )
                if not msg:
                    self._send_json(404, {"error": "Message not found."})
                    return

                db.execute(
                    "INSERT INTO MessageAction (EmployeeID, MessageID, ActionType, ActionAt) VALUES (%s,%s,%s,%s)",
                    (user["EmployeeID"], msg_id, action, now_val()),
                )

                inbox_map = {"Open": "Read", "Click": "Read", "Report": "Reported", "Ignore": "Ignored"}
                db.execute("UPDATE SimulatedMessage SET InboxStatus = %s WHERE MessageID = %s", (inbox_map[action], msg_id))

                delta_score = None
                if msg["TemplateType"] == "Phishing":
                    if action == "Report":
                        delta_score = 0
                    elif action == "Open":
                        delta_score = 50
                    elif action == "Click":
                        delta_score = 100
                elif msg["TemplateType"] == "Legitimate":
                    if action == "Report":
                        delta_score = 100
                    elif action in ("Open", "Click"):
                        delta_score = 0

                if delta_score is not None:
                    existing_risk = db.fetchone(
                        "SELECT * FROM RiskScore WHERE EmployeeID = %s ORDER BY RiskScoreID DESC LIMIT 1",
                        (user["EmployeeID"],),
                    )
                    if existing_risk:
                        new_score = max(existing_risk["Score"], delta_score)
                        db.execute("UPDATE RiskScore SET Score = %s, CreatedAt = %s WHERE RiskScoreID = %s", (new_score, now_val(), existing_risk["RiskScoreID"]))
                        risk_id = existing_risk["RiskScoreID"]
                    else:
                        new_score = delta_score
                        risk_id = db.execute(
                            "INSERT INTO RiskScore (EmployeeID, Score, CreatedAt) VALUES (%s,%s,%s)",
                            (user["EmployeeID"], new_score, now_val()),
                            returning_col="RiskScoreID",
                        )

                    if new_score in (50, 100):
                        existing_assign = db.fetchone(
                            "SELECT * FROM TrainingAssignment WHERE EmployeeID = %s",
                            (user["EmployeeID"],),
                        )
                        if not existing_assign:
                            assign_id = db.execute(
                                "INSERT INTO TrainingAssignment (EmployeeID, RiskScoreID, TrainingModuleID, Status, AssignedAt) VALUES (%s,%s,%s,'Assigned',%s)",
                                (user["EmployeeID"], risk_id, 1, now_val()),
                                returning_col="AssignmentID",
                            )
                            db.execute(
                                "INSERT INTO FollowUpTest (EmployeeID, AssignmentID, Title, Status) VALUES (%s,%s,%s,'Locked')",
                                (user["EmployeeID"], assign_id, "Phishing Awareness Follow-Up Quiz"),
                            )
                    self._send_json(200, {"action": action, "score": new_score})
                else:
                    self._send_json(200, {"action": action, "score": None, "admin_alert": True})
                return

            if path == "/api/employee/training/complete":
                user = self._require_role("Employee")
                if not user:
                    return
                ref_source = (body.get("referral_source") or "").strip()[:50] or None
                assign = db.fetchone(
                    "SELECT * FROM TrainingAssignment WHERE EmployeeID = %s ORDER BY AssignmentID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                if not assign:
                    self._send_json(400, {"error": "Training is not assigned for your account."})
                    return
                final_ref = ref_source or assign.get("ReferralSource")
                db.execute(
                    "UPDATE TrainingAssignment SET Status = 'Completed', CompletedAt = %s, ReferralSource = %s WHERE AssignmentID = %s",
                    (now_val(), final_ref, assign["AssignmentID"]),
                )
                db.execute("UPDATE FollowUpTest SET Status = 'Available' WHERE EmployeeID = %s AND Status = 'Locked'", (user["EmployeeID"],))
                self._send_json(200, {"status": "Completed", "referral_source": final_ref})
                return

            if path == "/api/employee/followup/submit":
                user = self._require_role("Employee")
                if not user:
                    return
                assign = db.fetchone(
                    "SELECT * FROM TrainingAssignment WHERE EmployeeID = %s ORDER BY AssignmentID DESC LIMIT 1",
                    (user["EmployeeID"],),
                )
                if not assign or assign["Status"] != "Completed":
                    self._send_json(403, {"error": "Complete Training First."})
                    return
                existing_result = db.fetchone("SELECT * FROM FollowUpResult WHERE EmployeeID = %s", (user["EmployeeID"],))
                if existing_result:
                    self._send_json(409, {"error": "1 Attempt Already Used."})
                    return
                opt = (body.get("option") or "").strip().upper()
                if opt not in ("A", "B", "C", "D"):
                    self._send_json(400, {"error": "Please select an option before submitting."})
                    return
                test = db.fetchone("SELECT * FROM FollowUpTest WHERE EmployeeID = %s", (user["EmployeeID"],))
                if not test:
                    self._send_json(404, {"error": "Follow-up test record not found."})
                    return
                score_map = {"A": 100, "B": 0, "C": 50, "D": 50}
                score = score_map[opt]
                db.execute(
                    "INSERT INTO FollowUpResult (EmployeeID, FollowUpTestID, SelectedOption, Score, CompletedAt) VALUES (%s,%s,%s,%s,%s)",
                    (user["EmployeeID"], test["FollowUpTestID"], opt, score, now_val()),
                )
                db.execute("UPDATE FollowUpTest SET Status = 'Completed' WHERE FollowUpTestID = %s", (test["FollowUpTestID"],))
                self._send_json(200, {"option": opt, "score": score})
                return

            self._send_json(404, {"error": "Endpoint not found."})
        finally:
            db.conn.close()

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json()
        db = get_db()

        try:
            if path.startswith("/api/admin/employees/"):
                if not self._require_role("Admin"):
                    return
                emp_id = int(path.rsplit("/", 1)[-1])
                emp = db.fetchone("SELECT * FROM Employee WHERE EmployeeID = %s", (emp_id,))
                if not emp:
                    self._send_json(404, {"error": "Employee not found."})
                    return
                first = (body.get("first_name") or emp["FirstName"]).strip()
                last = (body.get("last_name") or emp["LastName"]).strip()
                email = (body.get("email") or emp["Email"]).strip().lower()
                role = body.get("role") or emp["Role"]
                status = body.get("status") or emp["AccountStatus"]
                pw_hash = hash_password(body["password"]) if body.get("password") else emp["PasswordHash"]
                db.execute(
                    "UPDATE Employee SET FirstName = %s, LastName = %s, Email = %s, PasswordHash = %s, Role = %s, AccountStatus = %s WHERE EmployeeID = %s",
                    (first, last, email, pw_hash, role, status, emp_id),
                )
                self._send_json(200, {"updated": True})
                return

            if path.startswith("/api/admin/templates/"):
                if not self._require_role("Admin"):
                    return
                tmpl_id = int(path.rsplit("/", 1)[-1])
                tmpl = db.fetchone("SELECT * FROM EmailTemplate WHERE TemplateID = %s", (tmpl_id,))
                if not tmpl:
                    self._send_json(404, {"error": "Template not found."})
                    return
                db.execute(
                    "UPDATE EmailTemplate SET Name = %s, Subject = %s, SenderName = %s, SenderEmail = %s, Content = %s, TemplateType = %s WHERE TemplateID = %s",
                    (
                        (body.get("name") or tmpl["Name"]).strip(),
                        (body.get("subject") or tmpl["Subject"]).strip(),
                        (body.get("sender_name") or tmpl["SenderName"]).strip(),
                        (body.get("sender_email") or tmpl["SenderEmail"]).strip(),
                        body.get("content") if body.get("content") is not None else tmpl["Content"],
                        body.get("template_type") or tmpl["TemplateType"],
                        tmpl_id,
                    ),
                )
                self._send_json(200, {"updated": True})
                return

            self._send_json(404, {"error": "Endpoint not found."})
        finally:
            db.conn.close()


def main() -> None:
    global DB_TYPE
    env_port = os.environ.get("PORT")
    default_port = int(env_port) if env_port else 8000
    default_host = os.environ.get("HOST") or ("0.0.0.0" if env_port else "127.0.0.1")

    parser = argparse.ArgumentParser(description="Phishing Awareness and Training System Server")
    parser.add_argument("--oracle", action="store_true", help="Use Oracle Database (127.0.0.1:1521)")
    parser.add_argument("--sqlite", action="store_true", help="Use local SQLite instead of Oracle/MySQL")
    parser.add_argument("--host", type=str, default=default_host, help="Host to bind to")
    parser.add_argument("--port", type=int, default=default_port, help="Port to listen on (default: 8000 or $PORT)")
    args = parser.parse_args()

    if args.oracle:
        DB_TYPE = "oracle"
        print("Using Oracle Database (oracledb)")
    elif args.sqlite:
        DB_TYPE = "sqlite"
    else:
        DB_TYPE = os.environ.get("DB_TYPE", "mysql").lower()

    if DB_TYPE == "sqlite":
        init_sqlite_db()
        print(f"Using SQLite database at {SQLITE_PATH}")
    else:
        print(f"Using {DB_TYPE} database")

    server = ThreadingHTTPServer((args.host, args.port), AppHandler)
    print(f"Server running at http://{args.host}:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
