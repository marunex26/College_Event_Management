import os
import re
import time
import hmac
import hashlib
import secrets
import smtplib
import json
import threading
import html as html_lib
from datetime import datetime

from email.message import EmailMessage
from dotenv import load_dotenv
from bson import ObjectId
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, render_template_string, flash, jsonify
)
from werkzeug.security import (
    generate_password_hash, check_password_hash
)

# Load environment settings
load_dotenv()

# Import existing MongoDB connection
from db import database


# Flask configuration
app = Flask(__name__)

@app.template_filter('fmt_ts')
def fmt_ts_filter(ts):
    """Format a unix timestamp to a readable date string."""
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return "—"

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise ValueError("SECRET_KEY is missing from .env")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)


# MongoDB collections
users = database["users"]
pending_registrations = database["pending_registrations"]
pending_logins = database["pending_logins"]
pending_password_resets = database["pending_password_resets"]
events = database["events"]
event_registrations = database["event_registrations"]
notifications = database["notifications"]
judge_marks = database["judge_marks"]

TEST_NOTIFICATION_USNS = {"4HG24CS019", "4HG24CS037", "4HG24CS001", "4HG24CS031"}


def _is_test_notification_recipient(record):
    usn = (
        record.get("participant_usn")
        or record.get("student_usn")
        or record.get("usn")
        or ""
    ).strip().upper()
    return usn in TEST_NOTIFICATION_USNS


# Standard Departments
STANDARD_DEPARTMENTS = ["CSE", "ECE", "EEE", "Mechanical", "Civil", "AI&DS"]

DEPT_CODE_MAP = {
    "CS": "CSE",
    "EC": "ECE",
    "EE": "EEE",
    "ME": "Mechanical",
    "CV": "Civil",
    "AI": "AI&DS",
    "AD": "AI&DS",
}

def get_dept_from_usn(usn):
    if not usn:
        return "CSE"
    m = re.search(r'^4[A-Za-z]{2}\d{2}([A-Za-z]{2,3})\d{3}', usn.strip(), re.IGNORECASE)
    if m:
        code = m.group(1).upper()
        return DEPT_CODE_MAP.get(code, code)
    return "CSE"

def generate_event_security_key():
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "SEC-" + "".join(secrets.choice(chars) for _ in range(6))

def hash_security_key(key):
    if not key:
        return ""
    return hashlib.sha256(key.strip().upper().encode()).hexdigest()

DEPT_ALIASES = {
    "CS": "CSE", "CSE": "CSE",
    "EC": "ECE", "ECE": "ECE",
    "EE": "EEE", "EEE": "EEE",
    "ME": "MECHANICAL", "MECH": "MECHANICAL", "MECHANICAL": "MECHANICAL",
    "CV": "CIVIL", "CIVIL": "CIVIL",
    "AI": "AI&DS", "AIML": "AI&DS", "AI&ML": "AI&DS", "AD": "AI&DS", "AIDS": "AI&DS", "AI&DS": "AI&DS",
}

def _norm_dept(dept_str):
    d = (dept_str or "CSE").strip().upper()
    return DEPT_ALIASES.get(d, d)

def is_student_eligible_for_event(student_user_or_dept, event):
    if isinstance(student_user_or_dept, dict):
        student_dept = student_user_or_dept.get("department") or get_dept_from_usn(student_user_or_dept.get("usn"))
    else:
        student_dept = str(student_user_or_dept) if student_user_or_dept else "CSE"

    norm_stu = _norm_dept(student_dept)
    scope = event.get("participation_scope", "entire_college")
    org_dept = _norm_dept(event.get("organizing_department", "CSE"))

    if scope == "own_department":
        return norm_stu == org_dept
    elif scope == "selected_departments":
        allowed = [_norm_dept(d) for d in event.get("allowed_departments", [])]
        if org_dept not in allowed:
            allowed.append(org_dept)
        return norm_stu in allowed
    else:
        return True

def check_and_update_event_completion(event):
    if not event:
        return False
    if event.get("status") == "completed" or event.get("event_status") == "completed":
        return True

    try:
        event_date_str = event.get("date", "").strip()
        event_time_str = event.get("time", "").strip() or "23:59"
        if event_date_str:
            dt_str = f"{event_date_str} {event_time_str}"
            try:
                event_dt = datetime.strptime(dt_str, "%Y-%m-%d %H:%M")
            except ValueError:
                event_dt = datetime.strptime(event_date_str, "%Y-%m-%d")

            if datetime.now() > event_dt:
                events.update_one(
                    {"_id": event["_id"]},
                    {"$set": {
                        "status": "completed",
                        "event_status": "completed",
                        "completed_at": time.time(),
                        "security_key_hash": None,
                        "security_key_display": "EXPIRED"
                    }}
                )
                event["status"] = "completed"
                event["event_status"] = "completed"
                return True
    except Exception as e:
        print("[EventCompletion] Error checking completion:", e)
    return False

# Gmail configuration
MAIL_USERNAME = os.getenv("MAIL_USERNAME")
MAIL_PASSWORD = os.getenv("MAIL_PASSWORD")


# Default Authorized Administrative Credentials
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@campverse.com")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "AdminSecret@2025")
ADMIN_PHONE = os.getenv("ADMIN_PHONE", "9999999999")

ADMIN_SECRET_CODE = os.getenv("ADMIN_SECRET_CODE", "ADMIN@CV2025")


def get_staff_secret_code(role):
    """Retrieve staff secret access code from MongoDB, falling back to environment default."""
    try:
        user = users.find_one({"role": role})
        if user and user.get("secret_code"):
            return str(user["secret_code"]).strip()
    except Exception as e:
        print(f"[SecretCode] Error fetching {role} secret code:", e)
    if role == "admin":
        return ADMIN_SECRET_CODE
    return None


def set_staff_secret_code(role, new_code):
    """Update staff secret access code in MongoDB."""
    return users.update_one(
        {"role": role},
        {"$set": {"secret_code": new_code.strip()}},
        upsert=True
    )


def seed_default_accounts():
    """Ensure predefined Administrator and Department Representatives exist."""
    try:
        # 1. Admin account
        admin_doc = users.find_one({"role": "admin"})
        if not admin_doc:
            users.insert_one({
                "name": "System Administrator",
                "email": ADMIN_EMAIL.lower(),
                "phone": ADMIN_PHONE,
                "password_hash": generate_password_hash(ADMIN_PASSWORD),
                "role": "admin",
                "department": "All",
                "secret_code": ADMIN_SECRET_CODE,
                "email_verified": True,
                "created_at": time.time()
            })
            print(f"[Seed] Admin account initialized: {ADMIN_EMAIL}")
        else:
            admin_updates = {}
            if admin_doc.get("email") != ADMIN_EMAIL.lower():
                admin_updates["email"] = ADMIN_EMAIL.lower()
            if not admin_doc.get("password_hash") or not check_password_hash(admin_doc.get("password_hash", ""), ADMIN_PASSWORD):
                admin_updates["password_hash"] = generate_password_hash(ADMIN_PASSWORD)
            if not admin_doc.get("secret_code"):
                admin_updates["secret_code"] = ADMIN_SECRET_CODE
            if admin_updates:
                users.update_one({"_id": admin_doc["_id"]}, {"$set": admin_updates})
                print(f"[Seed] Admin account synced: {ADMIN_EMAIL}")

        # 2. Department Representatives for each standard department
        dept_reps = [
            {"name": "Prof. Arvind (CSE Rep)", "email": "rep_cse@campverse.com", "password": "Rep@CSE2025", "dept": "CSE", "phone": "9880011001"},
            {"name": "Prof. Kavitha (ECE Rep)", "email": "rep_ece@campverse.com", "password": "Rep@ECE2025", "dept": "ECE", "phone": "9880011002"},
            {"name": "Prof. Suresh (EEE Rep)", "email": "rep_eee@campverse.com", "password": "Rep@EEE2025", "dept": "EEE", "phone": "9880011003"},
            {"name": "Prof. Naveen (Mech Rep)", "email": "rep_mech@campverse.com", "password": "Rep@ME2025", "dept": "Mechanical", "phone": "9880011004"},
            {"name": "Prof. Rekha (Civil Rep)", "email": "rep_civil@campverse.com", "password": "Rep@CV2025", "dept": "Civil", "phone": "9880011005"},
        ]
        for rep in dept_reps:
            if not users.find_one({"email": rep["email"].lower()}):
                users.insert_one({
                    "name": rep["name"],
                    "email": rep["email"].lower(),
                    "phone": rep["phone"],
                    "password_hash": generate_password_hash(rep["password"]),
                    "role": "dept_rep",
                    "department": rep["dept"],
                    "email_verified": True,
                    "created_at": time.time()
                })
                print(f"[Seed] Dept Representative initialized: {rep['email']} ({rep['dept']})")

    except Exception as e:
        print("[Seed] Note during account check:", e)

seed_default_accounts()


# OTP settings
OTP_EXPIRY = 300       # 5 minutes
OTP_RESEND_WAIT = 60   # 60 seconds
MAX_OTP_ATTEMPTS = 5


# Generate OTP hash
def hash_otp(otp):
    return hmac.new(
        app.secret_key.encode(),
        otp.encode(),
        hashlib.sha256
    ).hexdigest()


# Send OTP through Gmail (Supports plain text + responsive HTML email)
def send_otp_email(receiver_email, otp, purpose="registration"):

    if not MAIL_USERNAME or not MAIL_PASSWORD:
        raise ValueError("Gmail settings are missing from .env")

    message = EmailMessage()

    if purpose == "registration":
        action_label = "Email Verification"
    elif purpose == "password_reset":
        action_label = "Password Reset"
    else:
        action_label = "Login Verification"
    message["Subject"] = f"CampVerse - {action_label} OTP"
    message["From"] = MAIL_USERNAME
    message["To"] = receiver_email

    text_content = f"""Hello,

Welcome to CampVerse!

Your {action_label.lower()} OTP is: {otp}

This OTP is valid for 5 minutes.
Please do not share this OTP with anyone.

Regards,
CampVerse Team
GOVERNMENT ENGINEERING COLLEGE MOSALEHOSAHALLI
"""
    message.set_content(text_content)

    html_content = f"""<!DOCTYPE html>
<html>
<body style="margin: 0; padding: 24px; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #0d0219; color: #ffffff;">
    <div style="max-width: 520px; margin: 0 auto; background: linear-gradient(145deg, #1b0a2e, #0c0618); border: 1px solid #9f4ae2; border-radius: 18px; padding: 32px; box-shadow: 0 0 25px rgba(165, 60, 255, 0.35);">
        <div style="text-align: center; margin-bottom: 24px;">
            <h1 style="color: #e5b3ff; margin: 0 0 8px; font-size: 28px; letter-spacing: 2px;">CampVerse</h1>
            <p style="color: #cbb4de; margin: 0; font-size: 14px;">Government Engineering College Mosalehosahalli</p>
        </div>
        <div style="border-top: 1px solid rgba(190, 100, 255, 0.3); margin: 18px 0;"></div>
        <p style="font-size: 16px; color: #f0e6ff; line-height: 1.6; margin-bottom: 20px;">
            Hello,<br><br>
            Your One-Time Password (OTP) for <strong>{action_label.lower()}</strong> on CampVerse is:
        </p>
        <div style="text-align: center; margin: 28px 0;">
            <span style="display: inline-block; background: rgba(140, 45, 230, 0.25); border: 2px dashed #b753ff; border-radius: 12px; padding: 14px 34px; font-size: 34px; font-weight: bold; letter-spacing: 8px; color: #f5d4ff;">
                {otp}
            </span>
        </div>
        <p style="font-size: 14px; color: #d0bcdb; text-align: center; margin-bottom: 24px;">
            ⏱️ This code is valid for <strong>5 minutes</strong>. Do not share it with anyone.
        </p>
        <div style="border-top: 1px solid rgba(190, 100, 255, 0.3); margin: 18px 0;"></div>
        <p style="font-size: 12px; color: #8e7a9e; text-align: center; margin: 0;">
            If you did not request this OTP, please disregard this email.
        </p>
    </div>
</body>
</html>"""
    message.add_alternative(html_content, subtype="html")

    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
        server.starttls()
        server.login(MAIL_USERNAME, MAIL_PASSWORD)
        server.send_message(message)


def _build_result_email_message(receiver_email, receiver_name, event_title, results):
    message = EmailMessage()
    message["Subject"] = f"CampVerse - 🏆 Results Announced: {event_title}"
    message["From"] = MAIL_USERNAME
    message["To"] = receiver_email

    winner = results.get("winner", "—")
    winner_usn = results.get("winner_usn", "")
    runner_up = results.get("runner_up", "—")
    runner_up_usn = results.get("runner_up_usn", "")
    third_place = results.get("third_place", "")
    third_place_usn = results.get("third_place_usn", "")
    remarks = results.get("remarks", "")

    winner_str = f"{winner} ({winner_usn})" if winner_usn else winner
    runner_str = f"{runner_up} ({runner_up_usn})" if runner_up_usn else runner_up
    third_str = f"{third_place} ({third_place_usn})" if third_place_usn else third_place

    text_content = f"""Hello {receiver_name},

Exciting news from CampVerse! The official results for '{event_title}' have been announced!

🏆 OFFICIAL WINNERS LIST:
🥇 1st Place (Winner): {winner_str}
🥈 2nd Place (1st Runner Up): {runner_str}
"""
    if third_place:
        text_content += f"🥉 3rd Place (2nd Runner Up): {third_str}\n"
    if remarks:
        text_content += f"\nCoordinator Remarks: {remarks}\n"

    text_content += """
Thank you for being part of CampVerse!
Regards,
CampVerse Team
GOVERNMENT ENGINEERING COLLEGE MOSALEHOSAHALLI
"""
    message.set_content(text_content)

    third_html = f"""<div style="margin-bottom: 8px;">
        <span style="font-size: 18px;">🥉</span> <strong style="color: #cd7f32; font-size: 16px;">3rd Place:</strong>
        <div style="font-size: 15px; color: #ffffff; margin-top: 4px; padding-left: 28px;">{third_str}</div>
    </div>""" if third_place else ""

    remarks_html = f"""<div style="background: rgba(163, 60, 255, 0.15); border: 1px dashed #b753ff; border-radius: 10px; padding: 14px; margin-bottom: 20px;">
        <strong style="color: #e5b3ff;">Coordinator Note:</strong>
        <p style="color: #d1bddf; margin: 6px 0 0; font-size: 14px;">{remarks}</p>
    </div>""" if remarks else ""

    html_content = f"""<!DOCTYPE html>
<html>
<body style="margin: 0; padding: 24px; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #0d0219; color: #ffffff;">
    <div style="max-width: 540px; margin: 0 auto; background: linear-gradient(145deg, #1b0a2e, #0c0618); border: 1px solid #ffc107; border-radius: 18px; padding: 32px; box-shadow: 0 0 25px rgba(255, 193, 7, 0.35);">
        <div style="text-align: center; margin-bottom: 24px;">
            <div style="font-size: 40px; margin-bottom: 8px;">🏆</div>
            <h1 style="color: #ffe066; margin: 0 0 8px; font-size: 26px; letter-spacing: 2px;">Event Results Announced!</h1>
            <p style="color: #e5b3ff; margin: 0; font-size: 16px; font-weight: bold;">{event_title}</p>
            <p style="color: #cbb4de; margin: 4px 0 0; font-size: 13px;">Government Engineering College Mosalehosahalli</p>
        </div>
        <div style="border-top: 1px solid rgba(255, 193, 7, 0.3); margin: 18px 0;"></div>
        <p style="font-size: 15px; color: #f0e6ff; line-height: 1.6;">
            Hello <strong>{receiver_name}</strong>,<br><br>
            The official results for <strong>{event_title}</strong> have just been published! Hearty congratulations to the winners and all participants.
        </p>

        <div style="background: rgba(255, 193, 7, 0.1); border: 1px solid rgba(255, 193, 7, 0.35); border-radius: 12px; padding: 18px; margin: 20px 0;">
            <div style="margin-bottom: 12px; padding-bottom: 10px; border-bottom: 1px dashed rgba(255, 193, 7, 0.25);">
                <span style="font-size: 18px;">🥇</span> <strong style="color: #ffd700; font-size: 16px;">1st Place (Winner):</strong>
                <div style="font-size: 15px; color: #ffffff; margin-top: 4px; padding-left: 28px;">{winner_str}</div>
            </div>
            <div style="margin-bottom: 12px; padding-bottom: 10px; border-bottom: 1px dashed rgba(255, 193, 7, 0.25);">
                <span style="font-size: 18px;">🥈</span> <strong style="color: #e0e0e0; font-size: 16px;">2nd Place (1st Runner Up):</strong>
                <div style="font-size: 15px; color: #ffffff; margin-top: 4px; padding-left: 28px;">{runner_str}</div>
            </div>
            {third_html}
        </div>

        {remarks_html}

        <div style="border-top: 1px solid rgba(255, 193, 7, 0.3); margin: 18px 0;"></div>
        <p style="font-size: 12px; color: #8e7a9e; text-align: center; margin: 0;">
            CampVerse • Connecting talent across campuses
        </p>
    </div>
</body>
</html>"""
    message.add_alternative(html_content, subtype="html")
    return message


# Send Event Result Announcement Email to students
def send_result_notification_email(receiver_email, receiver_name, event_title, results):
    if not MAIL_USERNAME or not MAIL_PASSWORD:
        return False
    try:
        message = _build_result_email_message(receiver_email, receiver_name, event_title, results)
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.starttls()
            server.login(MAIL_USERNAME, MAIL_PASSWORD)
            server.send_message(message)
        return True
    except Exception as e:
        print(f"[Email] Failed sending result to {receiver_email}:", e)
        return False


def send_bulk_result_notifications(event_id, event_title, results, event=None):
    """Notify all eligible students (from users collection, including non-participants) by event scope, plus all registered participants, over a single SMTP connection."""
    if not MAIL_USERNAME or not MAIL_PASSWORD:
        print("[NotificationWorker] MAIL_USERNAME or MAIL_PASSWORD missing; skipping bulk emails.")
        return

    def worker():
        try:
            ev_doc = event
            if not ev_doc:
                try:
                    ev_doc = events.find_one({"_id": ObjectId(event_id)})
                except Exception:
                    ev_doc = None

            recipients = {}  # email -> name

            # 1. All registered participants for this event
            reg_query = {"$or": [{"event_id": str(event_id)}]}
            if ObjectId.is_valid(str(event_id)):
                reg_query["$or"].append({"event_id": ObjectId(event_id)})
            regs = list(event_registrations.find(reg_query))
            for r in regs:
                if not _is_test_notification_recipient(r):
                    continue
                email = (r.get("student_email") or "").strip().lower()
                name = r.get("participant_name") or r.get("student_name") or "Student"
                if email and email not in recipients:
                    recipients[email] = name

            # 2. All registered students in the application (same source as Admin Student Directory)
            all_students = list(users.find({"role": "student"}))
            for stu in all_students:
                if not _is_test_notification_recipient(stu):
                    continue
                email = (stu.get("email") or "").strip().lower()
                if not email or email in recipients:
                    continue
                if ev_doc is None or is_student_eligible_for_event(stu, ev_doc):
                    recipients[email] = stu.get("name") or "Student"

            if not recipients:
                print(f"[NotificationWorker] No eligible recipients found for {event_title}.")
                return

            print(f"[NotificationWorker] Sending '{event_title}' results to {len(recipients)} student(s)...")
            with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as server:
                server.starttls()
                server.login(MAIL_USERNAME, MAIL_PASSWORD)
                for email, name in recipients.items():
                    try:
                        msg = _build_result_email_message(email, name, event_title, results)
                        server.send_message(msg)
                    except Exception as send_err:
                        print(f"[NotificationWorker] Failed sending to {email}: {send_err}")
            print(f"[NotificationWorker] Completed sending '{event_title}' results.")
        except Exception as e:
            print("[NotificationWorker] Error in background result email dispatcher:", e)

    import threading
    threading.Thread(target=worker, daemon=True).start()


def send_bulk_new_event_notifications(event_doc):
    """Notify all eligible students (department-wise or entire college) when a new event is created."""
    if not event_doc:
        return

    title = event_doc.get("title", "New Campus Event")
    org_dept = event_doc.get("organizing_department", "CSE")
    scope = event_doc.get("participation_scope", "entire_college")
    date_str = event_doc.get("date", "")
    time_str = event_doc.get("time", "") or "TBD"
    venue_str = event_doc.get("venue", "Campus Venue TBD")

    try:
        notifications.insert_one({
            "type": "new_event",
            "event_id": str(event_doc.get("_id", "")),
            "event_title": title,
            "recipient_usns": sorted(TEST_NOTIFICATION_USNS),
            "organizing_department": org_dept,
            "participation_scope": scope,
            "message": f"📢 New Event: '{title}' by {org_dept} on {date_str} ({time_str}) at {venue_str}.",
            "created_at": time.time()
        })
    except Exception as e:
        print("[NewEventNotif] Error saving notification:", e)

    if not MAIL_USERNAME or not MAIL_PASSWORD:
        return

    def worker():
        try:
            all_students = list(users.find({"role": "student"}))
            recipients = {}
            for stu in all_students:
                if not _is_test_notification_recipient(stu):
                    continue
                email = (stu.get("email") or "").strip().lower()
                if not email or email in recipients:
                    continue
                if is_student_eligible_for_event(stu, event_doc):
                    recipients[email] = stu.get("name") or "Student"

            if not recipients:
                return

            scope_label = "Entire College" if scope == "entire_college" else (
                f"{org_dept} Department" if scope == "own_department"
                else ", ".join(event_doc.get("allowed_departments", [org_dept]))
            )
            category_str = event_doc.get("category", "Campus Event")
            description_str = (event_doc.get("description") or "").strip()
            coord_name_str = event_doc.get("coordinator_name", "Event Coordinator")
            max_seats_val = event_doc.get("max_seats")
            seats_str = f"{max_seats_val} Seats" if max_seats_val else "Unlimited Seats"
            subject = f"CampVerse - 🎪 New Event Poster: {title} ({org_dept})"

            import html as html_lib
            safe_title = html_lib.escape(title)
            safe_org = html_lib.escape(org_dept)
            safe_cat = html_lib.escape(category_str)
            safe_scope = html_lib.escape(scope_label)
            safe_date = html_lib.escape(date_str)
            safe_time = html_lib.escape(time_str)
            safe_venue = html_lib.escape(venue_str)
            safe_coord = html_lib.escape(coord_name_str)
            safe_seats = html_lib.escape(seats_str)
            safe_desc = html_lib.escape(description_str).replace("\n", "<br>")

            with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as server:
                server.starttls()
                server.login(MAIL_USERNAME, MAIL_PASSWORD)
                for email, name in recipients.items():
                    try:
                        safe_name = html_lib.escape(name)
                        msg = EmailMessage()
                        msg["Subject"] = subject
                        msg["From"] = MAIL_USERNAME
                        msg["To"] = email
                        msg.set_content(
                            f"Hello {name},\n\n"
                            f"A new campus event '{title}' has been launched by {org_dept} ({scope_label})!\n\n"
                            f"Category: {category_str}\n"
                            f"Date: {date_str}\nTime: {time_str}\nVenue: {venue_str}\n"
                            f"Coordinator: {coord_name_str}\nCapacity: {seats_str}\n\n"
                            f"{description_str}\n\n"
                            f"Log in to CampVerse Student Dashboard to view details and register.\n\n"
                            f"Regards,\nCampVerse Team\nGovernment Engineering College Mosalehosahalli"
                        )

                        poster_html = f"""<!DOCTYPE html>
<html>
<body style="margin: 0; padding: 24px; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #090114; color: #ffffff;">
    <div style="max-width: 580px; margin: 0 auto; background: linear-gradient(145deg, #1b0a2e, #0c0418); border: 2px solid #b753ff; border-radius: 22px; overflow: hidden; box-shadow: 0 0 32px rgba(183, 83, 255, 0.4);">
        <!-- Poster Top Banner -->
        <div style="background: linear-gradient(135deg, #5a12a8, #28084d, #130326); padding: 30px 26px 22px; text-align: center; border-bottom: 1px solid rgba(190, 110, 255, 0.4);">
            <div style="font-size: 12px; letter-spacing: 3px; text-transform: uppercase; color: #6edff6; font-weight: bold; margin-bottom: 8px;">
                ✦ CAMPVERSE OFFICIAL EVENT POSTER ✦
            </div>
            <h1 style="margin: 0 0 10px; font-size: 28px; color: #ffffff; letter-spacing: 1.5px; text-shadow: 0 0 14px rgba(241, 194, 255, 0.6);">
                🎪 {safe_title}
            </h1>
            <div style="margin-top: 10px;">
                <span style="display: inline-block; background: rgba(163, 60, 255, 0.35); border: 1px solid #d58aff; color: #f5d4ff; padding: 5px 14px; border-radius: 20px; font-size: 12px; font-weight: bold; margin: 2px;">
                    🏛️ {safe_org}
                </span>
                <span style="display: inline-block; background: rgba(0, 210, 255, 0.2); border: 1px solid #00d2ff; color: #aeeeff; padding: 5px 14px; border-radius: 20px; font-size: 12px; font-weight: bold; margin: 2px;">
                    🏷️ {safe_cat}
                </span>
                <span style="display: inline-block; background: rgba(255, 215, 0, 0.18); border: 1px solid #ffd700; color: #ffe680; padding: 5px 14px; border-radius: 20px; font-size: 12px; font-weight: bold; margin: 2px;">
                    🌐 {safe_scope}
                </span>
            </div>
        </div>

        <!-- Poster Body -->
        <div style="padding: 26px;">
            <p style="font-size: 15px; color: #f0e6ff; line-height: 1.6; margin-top: 0;">
                Hello <strong style="color: #e5b3ff;">{safe_name}</strong>,<br>
                You are invited to an exciting upcoming campus event! Here are the official event poster details:
            </p>

            <!-- Event Info Grid -->
            <div style="background: rgba(140, 45, 230, 0.14); border: 1px solid rgba(190, 110, 255, 0.35); border-radius: 14px; padding: 18px; margin: 18px 0;">
                <table width="100%" cellpadding="6" cellspacing="0" style="font-size: 14px; color: #f1e6ff;">
                    <tr>
                        <td style="color: #ffd700; font-weight: bold; width: 42%;">📅 Date:</td>
                        <td>{safe_date}</td>
                    </tr>
                    <tr>
                        <td style="color: #ffd700; font-weight: bold;">⏰ Time:</td>
                        <td>{safe_time}</td>
                    </tr>
                    <tr>
                        <td style="color: #6edff6; font-weight: bold;">📍 Venue:</td>
                        <td>{safe_venue}</td>
                    </tr>
                    <tr>
                        <td style="color: #a8ffb2; font-weight: bold;">👤 Coordinator:</td>
                        <td>{safe_coord}</td>
                    </tr>
                    <tr>
                        <td style="color: #e5b3ff; font-weight: bold;">🎟️ Capacity:</td>
                        <td>{safe_seats}</td>
                    </tr>
                </table>
            </div>

            <!-- Description Box -->
            <div style="background: rgba(255, 255, 255, 0.04); border-left: 3px solid #b753ff; border-radius: 8px; padding: 14px 16px; margin-bottom: 22px;">
                <div style="font-size: 12px; text-transform: uppercase; letter-spacing: 1px; color: #d58aff; font-weight: bold; margin-bottom: 6px;">
                    About the Event
                </div>
                <div style="font-size: 14px; color: #e2d2f0; line-height: 1.55;">
                    {safe_desc}
                </div>
            </div>

            <!-- CTA Banner -->
            <div style="text-align: center; margin: 22px 0 8px;">
                <div style="display: inline-block; background: linear-gradient(135deg, #a838ff, #7011d0); border: 1px solid #d58aff; color: #ffffff; padding: 12px 28px; border-radius: 30px; font-size: 14px; font-weight: bold; letter-spacing: 1px;">
                    🚀 Log in to CampVerse Student Dashboard to Register
                </div>
            </div>
        </div>

        <!-- Footer -->
        <div style="background: rgba(0, 0, 0, 0.35); padding: 16px 24px; text-align: center; border-top: 1px solid rgba(190, 110, 255, 0.25);">
            <p style="margin: 0; font-size: 12px; color: #cbb4de;">
                CampVerse • Government Engineering College Mosalehosahalli
            </p>
            <p style="margin: 4px 0 0; font-size: 11px; color: #8e7a9e;">
                Uniting Campuses. Empowering Talent.
            </p>
        </div>
    </div>
</body>
</html>"""
                        msg.add_alternative(poster_html, subtype="html")
                        server.send_message(msg)
                    except Exception as send_err:
                        print(f"[NewEventNotif] Failed sending to {email}: {send_err}")
        except Exception as e:
            print("[NewEventNotif] Error in background dispatcher:", e)

    import threading
    threading.Thread(target=worker, daemon=True).start()


# Send Event Security Key to Assigned Coordinator via Email
def send_event_security_key_email(receiver_email, coordinator_name, event_title, event_id, raw_key):
    if not MAIL_USERNAME or not MAIL_PASSWORD:
        return False
    try:
        message = EmailMessage()
        message["Subject"] = f"CampVerse - 🔑 Event Security Key: {event_title}"
        message["From"] = MAIL_USERNAME
        message["To"] = receiver_email

        text_content = f"""Hello {coordinator_name},

You have been assigned as the Event Coordinator for:
Event: {event_title}
Event ID: {event_id}

Your unique Event Security Key is: {raw_key}

This key is required along with your coordinator credentials to manage the event, record attendance, and enter official results.
Do not share this security key with unauthorized persons.

Regards,
CampVerse Team
Government Engineering College Mosalehosahalli
"""
        message.set_content(text_content)

        html_content = f"""<!DOCTYPE html>
<html>
<body style="margin: 0; padding: 24px; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #0d0219; color: #ffffff;">
    <div style="max-width: 520px; margin: 0 auto; background: linear-gradient(145deg, #1b0a2e, #0c0618); border: 1px solid #00d2ff; border-radius: 18px; padding: 32px; box-shadow: 0 0 25px rgba(0, 210, 255, 0.35);">
        <div style="text-align: center; margin-bottom: 24px;">
            <div style="font-size: 38px; margin-bottom: 6px;">🔑</div>
            <h1 style="color: #6edff6; margin: 0 0 8px; font-size: 24px; letter-spacing: 2px;">Event Security Key</h1>
            <p style="color: #e5b3ff; margin: 0; font-size: 16px; font-weight: bold;">{event_title}</p>
            <p style="color: #9cb4de; margin: 4px 0 0; font-size: 13px;">Event ID: {event_id}</p>
        </div>
        <div style="border-top: 1px solid rgba(0, 210, 255, 0.3); margin: 18px 0;"></div>
        <p style="font-size: 15px; color: #f0e6ff; line-height: 1.6;">
            Hello <strong>{coordinator_name}</strong>,<br><br>
            You have been assigned as an official Event Coordinator for <strong>{event_title}</strong>. Your required event-specific security key is:
        </p>
        <div style="text-align: center; margin: 28px 0;">
            <span style="display: inline-block; background: rgba(0, 210, 255, 0.15); border: 2px dashed #00d2ff; border-radius: 12px; padding: 14px 28px; font-size: 28px; font-weight: bold; letter-spacing: 6px; color: #6edff6; font-family: monospace;">
                {raw_key}
            </span>
        </div>
        <p style="font-size: 13px; color: #d0bcdb; text-align: center; margin-bottom: 24px;">
            ⚠️ This key is required along with your coordinator login credentials to access event management and enter results.
        </p>
        <div style="border-top: 1px solid rgba(0, 210, 255, 0.3); margin: 18px 0;"></div>
        <p style="font-size: 12px; color: #8e7a9e; text-align: center; margin: 0;">
            CampVerse • Government Engineering College Mosalehosahalli
        </p>
    </div>
</body>
</html>"""
        message.add_alternative(html_content, subtype="html")

        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.starttls()
            server.login(MAIL_USERNAME, MAIL_PASSWORD)
            server.send_message(message)
        return True
    except Exception as e:
        print("[Email] Error sending security key email:", e)
        return False


# Homepage
@app.route("/")
def home():
    from datetime import timedelta
    candidates = list(events.find({"status": {"$in": ["approved", "completed"]}}).sort("created_at", -1))
    now_dt = datetime.now()
    one_week_ago_dt = now_dt - timedelta(days=7)
    one_week_ago_ts = time.time() - (7 * 86400)

    home_events = []
    for ev in candidates:
        is_completed = check_and_update_event_completion(ev)
        ev["is_completed"] = is_completed
        if not is_completed and ev.get("status") == "approved":
            # Show approved events scheduled within 1 week ago or upcoming
            recent_or_upcoming = True
            try:
                ev_dt = datetime.strptime((ev.get("date") or "").strip(), "%Y-%m-%d")
                if ev_dt < one_week_ago_dt:
                    recent_or_upcoming = False
            except Exception:
                pass
            if recent_or_upcoming:
                home_events.append(ev)
        elif is_completed:
            # Show completed events from within the last 1 week only
            within_week = False
            comp_ts = ev.get("completed_at")
            if comp_ts and float(comp_ts) >= one_week_ago_ts:
                within_week = True
            else:
                try:
                    ev_dt = datetime.strptime((ev.get("date") or "").strip(), "%Y-%m-%d")
                    if ev_dt >= one_week_ago_dt:
                        within_week = True
                except Exception:
                    pass
            if within_week:
                home_events.append(ev)

    user_role = session.get("user_role")
    current_user = None
    if session.get("user_id") and user_role:
        role_labels = {
            "student": "Student",
            "coordinator": "Event Coordinator",
            "dept_rep": "Department Representative",
            "admin": "Administrator",
        }
        current_user = {
            "name": session.get("user_name", "User"),
            "email": session.get("user_email", ""),
            "phone": session.get("user_phone", ""),
            "usn": session.get("user_usn", ""),
            "department": session.get("user_department", ""),
            "role": user_role,
            "role_label": role_labels.get(user_role, user_role.replace("_", " ").title()),
        }
    return render_template("index.html", approved_events=home_events[:12], user_role=user_role, current_user=current_user)


# Student registration (Public sign-up is for students only)
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "GET":
        return render_template("register.html")

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")
    usn = request.form.get("usn", "").strip().upper()

    def render_register_error(error_message):
        return render_template(
            "register.html",
            error=error_message,
            name=name,
            email=email,
            phone=phone,
            usn=usn
        )

    # Name validation
    if (
        len(name) < 3
        or len(name) > 60
        or not re.fullmatch(r"[A-Za-z]+(?: [A-Za-z]+)*", name)
    ):
        return render_register_error("Enter a valid name using letters and spaces only.")

    # Email validation (accepts any valid email format: college email, personal email, etc.)
    if not re.fullmatch(
        r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$",
        email
    ):
        return render_register_error("Please enter a valid email address.")

    # Phone validation
    if not re.fullmatch(r"[6-9][0-9]{9}", phone):
        return render_register_error("Enter a valid 10-digit phone number starting with 6-9.")

    # USN validation (starts with 4, 2 letters, 2 digits, 2-3 letters, 3 digits)
    if not re.fullmatch(r'^4[A-Za-z]{2}\d{2}[A-Za-z]{2,3}\d{3}[A-Za-z]*$', usn, re.IGNORECASE):
        return render_register_error("⚠️ Invalid USN format! Must start with 4, followed by 2 college letters (e.g. HG), 2-digit year (e.g. 24), department (e.g. CS), and 3-digit roll number. Example: 4HG24CS001")

    # Password validation (Minimum 6 characters, passwords must match)
    if len(password) < 6 or len(password) > 128:
        return render_register_error("Password must contain at least 6 characters.")

    if password != confirm_password:
        return render_register_error("Passwords do not match.")

    # Check existing accounts
    existing_user = users.find_one({
        "$or": [
            {"email": email},
            {"phone": phone}
        ]
    })

    if existing_user:
        return render_register_error("This email or phone number is already registered.")

    # Prevent another pending registration using the same phone
    other_pending = pending_registrations.find_one({
        "phone": phone,
        "email": {"$ne": email}
    })

    if other_pending:
        return render_register_error("This phone number is already being used for registration.")

    # Generate six-digit OTP
    otp = str(secrets.randbelow(900000) + 100000)

    # Store pending registration with both plain string OTP and hash for bulletproof verification
    pending_data = {
        "name": name,
        "email": email,
        "phone": phone,
        "usn": usn,
        "password_hash": generate_password_hash(password),
        "otp": otp,
        "otp_hash": hash_otp(otp),
        "expires_at": time.time() + OTP_EXPIRY,
        "last_sent_at": time.time(),
        "attempts": 0
    }

    pending_registrations.replace_one(
        {"email": email},
        pending_data,
        upsert=True
    )

    # Send OTP
    try:
        send_otp_email(email, otp)
    except Exception as e:
        pending_registrations.delete_one({"email": email})
        print("OTP email error:", e)
        return render_register_error(
            "Unable to send OTP. Please check your network and try again."
        )

    session.clear()
    session["pending_email"] = email

    return redirect(url_for("verify_otp"))


# OTP verification page
@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():

    email = session.get("pending_email") or request.form.get("email", "").strip().lower()

    if not email:
        return redirect(url_for("register"))

    pending = pending_registrations.find_one({"email": email})

    if not pending:
        session.pop("pending_email", None)
        return redirect(url_for("register"))

    if request.method == "GET":
        return render_template("verify_otp.html", email=email)

    raw_otp = request.form.get("otp", "")
    entered_otp = re.sub(r"[^0-9]", "", raw_otp)

    if len(entered_otp) != 6:
        return render_template(
            "verify_otp.html",
            email=email,
            error="Enter a valid six-digit OTP."
        )

    if time.time() > pending["expires_at"]:
        pending_registrations.delete_one({"email": email})
        session.pop("pending_email", None)
        return render_template(
            "register.html",
            error="OTP expired. Please register again.",
            name=pending.get("name", ""),
            email=email,
            phone=pending.get("phone", "")
        )

    if pending["attempts"] >= MAX_OTP_ATTEMPTS:
        pending_registrations.delete_one({"email": email})
        session.pop("pending_email", None)
        return render_template(
            "register.html",
            error="Maximum OTP attempts reached. Please register again.",
            name=pending.get("name", ""),
            email=email,
            phone=pending.get("phone", "")
        )

    # Compare OTP cleanly
    expected_otp = str(pending.get("otp", "")).strip()
    expected_hash = str(pending.get("otp_hash", "")).strip()

    is_valid = (
        (entered_otp == expected_otp if expected_otp else False)
        or (hmac.compare_digest(hash_otp(entered_otp), expected_hash) if expected_hash else False)
    )

    if not is_valid:
        pending_registrations.update_one(
            {"email": email},
            {"$inc": {"attempts": 1}}
        )
        remaining = MAX_OTP_ATTEMPTS - pending["attempts"] - 1

        if remaining <= 0:
            pending_registrations.delete_one({"email": email})
            session.pop("pending_email", None)
            return render_template(
                "register.html",
                error="Maximum OTP attempts reached. Please register again.",
                name=pending.get("name", ""),
                email=email,
                phone=pending.get("phone", "")
            )

        return render_template(
            "verify_otp.html",
            email=email,
            error=f"Incorrect OTP. You have {remaining} attempts remaining."
        )

    # Recheck uniqueness before creating account
    existing_user = users.find_one({
        "$or": [
            {"email": email},
            {"phone": pending["phone"]}
        ]
    })

    if existing_user:
        pending_registrations.delete_one({"email": email})
        session.pop("pending_email", None)
        return render_template(
            "register.html",
            error="This email or phone number is already registered."
        )

    # Create verified student account
    stu_dept = get_dept_from_usn(pending.get("usn", ""))
    new_user = {
        "name": pending["name"],
        "email": email,
        "phone": pending["phone"],
        "usn": pending.get("usn", ""),
        "department": stu_dept,
        "password_hash": pending["password_hash"],
        "role": "student",
        "email_verified": True,
        "created_at": time.time()
    }
    insert_res = users.insert_one(new_user)

    pending_registrations.delete_one({"email": email})
    session.clear()

    # Log student directly into their dashboard!
    session["user_id"] = str(insert_res.inserted_id)
    session["user_name"] = new_user["name"]
    session["user_role"] = "student"
    session["user_email"] = email
    session["user_phone"] = new_user["phone"]
    session["user_usn"] = new_user.get("usn", "")
    session["user_department"] = stu_dept

    flash("Email verified successfully! Welcome to CampVerse.", "success")
    return redirect(url_for("home"))


# Resend OTP
@app.route("/resend-otp", methods=["POST"])
def resend_otp():

    email = session.get("pending_email") or request.form.get("email", "").strip().lower()

    if not email:
        return redirect(url_for("register"))

    pending = pending_registrations.find_one({"email": email})

    if not pending:
        session.pop("pending_email", None)
        return redirect(url_for("register"))

    if time.time() - pending["last_sent_at"] < OTP_RESEND_WAIT:
        return render_template(
            "verify_otp.html",
            email=email,
            error="Please wait 60 seconds before requesting another OTP."
        )

    # Generate a new random OTP
    otp = str(secrets.randbelow(900000) + 100000)

    try:
        send_otp_email(email, otp)
    except Exception as e:
        print("Resend OTP error:", e)
        return render_template(
            "verify_otp.html",
            email=email,
            error="Unable to resend OTP. Please try again."
        )

    pending_registrations.update_one(
        {"email": email},
        {
            "$set": {
                "otp": otp,
                "otp_hash": hash_otp(otp),
                "expires_at": time.time() + OTP_EXPIRY,
                "last_sent_at": time.time(),
                "attempts": 0
            }
        }
    )

    return render_template(
        "verify_otp.html",
        email=email,
        message="A new OTP has been sent to your email address."
    )


# Login (Students only)
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    # Only students use this route
    identifier = request.form.get("identifier", "").strip()
    password = request.form.get("password", "")

    if not identifier or not password:
        return render_template("login.html", error="Enter your email/phone and password.")

    if "@" in identifier:
        identifier_clean = identifier.lower()
        user = users.find_one({"role": "student", "email": identifier_clean})
        not_found_msg = "Email is not registered or not correct."
    else:
        digits = re.sub(r"[\s\-()]+", "", identifier)
        if digits.startswith("+91") and len(digits) == 13:
            digits = digits[3:]
        elif digits.startswith("91") and len(digits) == 12:
            digits = digits[2:]
        elif digits.startswith("0") and len(digits) == 11:
            digits = digits[1:]
        user = users.find_one({
            "role": "student",
            "$or": [{"phone": digits}, {"phone": identifier}]
        })
        not_found_msg = "Mobile phone number is not registered or not correct."

    if not user:
        return render_template("login.html", error=not_found_msg)

    if not user.get("email_verified", False):
        return render_template("login.html", error="Email is not verified. Please complete OTP verification.")

    if not check_password_hash(user["password_hash"], password):
        return render_template("login.html", error="Password is wrong.")

    session.clear()
    session["user_id"] = str(user["_id"])
    session["user_name"] = user["name"]
    session["user_role"] = user["role"]
    session["user_email"] = user.get("email", "")
    session["user_phone"] = user.get("phone", "")
    session["user_usn"] = user.get("usn", "")
    session["user_department"] = user.get("department") or get_dept_from_usn(user.get("usn", ""))

    return redirect(url_for("home"))



# Login with OTP - Request OTP (Student only)
@app.route("/login-otp", methods=["GET", "POST"])
def login_otp():

    if request.method == "GET":
        return render_template("login_otp.html")

    email = request.form.get("email", "").strip().lower()

    if not email or not re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email):
        return render_template("login_otp.html", error="Please enter a valid student email address.")

    # Prevent coordinators, admins, and department representatives from using student OTP login
    staff_user = users.find_one({"role": {"$in": ["coordinator", "admin", "dept_rep"]}, "email": email})
    if staff_user:
        return render_template(
            "login_otp.html",
            error="Staff accounts (Coordinators, Department Representatives & Administrators) must sign in at Staff Login."
        )

    user = users.find_one({"role": "student", "email": email})

    if not user:
        return render_template(
            "login_otp.html",
            error="No student account found with this email. Please register first or check your email."
        )

    otp = str(secrets.randbelow(900000) + 100000)

    pending_data = {
        "email": email,
        "role": "student",
        "otp": otp,
        "otp_hash": hash_otp(otp),
        "expires_at": time.time() + OTP_EXPIRY,
        "last_sent_at": time.time(),
        "attempts": 0
    }

    pending_logins.replace_one({"email": email}, pending_data, upsert=True)

    try:
        send_otp_email(email, otp, purpose="login")
    except Exception as e:
        print("Login OTP send error:", e)
        return render_template("login_otp.html", error="Unable to send OTP. Please try again.")

    session.clear()
    session["pending_login_email"] = email
    session["pending_login_role"] = "student"

    return redirect(url_for("verify_login_otp"))


# Verify Login OTP
@app.route("/verify-login-otp", methods=["GET", "POST"])
def verify_login_otp():

    email = session.get("pending_login_email") or request.form.get("email", "").strip().lower()
    role = session.get("pending_login_role")

    if not email:
        return redirect(url_for("login_otp"))

    pending = pending_logins.find_one({"email": email})

    if not pending:
        return redirect(url_for("login_otp"))

    if request.method == "GET":
        return render_template("verify_login_otp.html", email=email)

    raw_otp = request.form.get("otp", "")
    entered_otp = re.sub(r"[^0-9]", "", raw_otp)

    if len(entered_otp) != 6:
        return render_template("verify_login_otp.html", email=email, error="Enter a valid six-digit OTP.")

    if time.time() > pending["expires_at"]:
        pending_logins.delete_one({"email": email})
        return render_template("login_otp.html", error="OTP expired. Please request a new OTP.")

    expected_otp = str(pending.get("otp", "")).strip()
    expected_hash = str(pending.get("otp_hash", "")).strip()

    is_valid = (
        (entered_otp == expected_otp if expected_otp else False)
        or (hmac.compare_digest(hash_otp(entered_otp), expected_hash) if expected_hash else False)
    )

    if not is_valid:
        pending_logins.update_one({"email": email}, {"$inc": {"attempts": 1}})
        return render_template("verify_login_otp.html", email=email, error="Incorrect OTP. Please try again.")

    user = users.find_one({"email": email, "role": pending.get("role", "student")})
    if not user:
        return redirect(url_for("login_otp"))

    pending_logins.delete_one({"email": email})
    session.clear()
    session["user_id"] = str(user["_id"])
    session["user_name"] = user["name"]
    session["user_role"] = user["role"]
    session["user_email"] = user.get("email", "")
    session["user_phone"] = user.get("phone", "")
    session["user_usn"] = user.get("usn", "")
    session["user_department"] = user.get("department") or get_dept_from_usn(user.get("usn", ""))

    return redirect(url_for("home"))


# Resend Login OTP
@app.route("/resend-login-otp", methods=["POST"])
def resend_login_otp():
    email = session.get("pending_login_email") or request.form.get("email", "").strip().lower()
    if not email:
        return redirect(url_for("login_otp"))

    pending = pending_logins.find_one({"email": email})
    if not pending:
        return redirect(url_for("login_otp"))

    if time.time() - pending["last_sent_at"] < OTP_RESEND_WAIT:
        return render_template("verify_login_otp.html", email=email, error="Please wait 60 seconds before resending.")

    otp = str(secrets.randbelow(900000) + 100000)
    try:
        send_otp_email(email, otp, purpose="login")
    except Exception as e:
        print("Resend login OTP error:", e)
        return render_template("verify_login_otp.html", email=email, error="Unable to resend OTP.")

    pending_logins.update_one(
        {"email": email},
        {"$set": {"otp": otp, "otp_hash": hash_otp(otp), "expires_at": time.time() + OTP_EXPIRY, "last_sent_at": time.time(), "attempts": 0}}
    )

    return render_template("verify_login_otp.html", email=email, message="A new OTP has been sent to your email.")


# =========================================================
# FORGOT PASSWORD & RESET PASSWORD WITH EMAIL OTP
# =========================================================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "GET":
        return render_template("forgot_password.html")

    email = request.form.get("email", "").strip().lower()

    if not email or not re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email):
        return render_template("forgot_password.html", error="Please enter a valid email address.", email=email)

    user = users.find_one({"email": email, "role": "student"})
    if not user:
        return render_template(
            "forgot_password.html",
            error="No verified student account found with this email. Please register or check the email entered.",
            email=email
        )

    # Generate 6-digit OTP
    otp = str(secrets.randbelow(900000) + 100000)

    pending_data = {
        "email": email,
        "otp": otp,
        "otp_hash": hash_otp(otp),
        "expires_at": time.time() + OTP_EXPIRY,
        "last_sent_at": time.time(),
        "attempts": 0
    }

    pending_password_resets.replace_one({"email": email}, pending_data, upsert=True)

    try:
        send_otp_email(email, otp, purpose="password_reset")
    except Exception as e:
        print("Password reset OTP error:", e)
        return render_template("forgot_password.html", error="Unable to send OTP email. Please try again.", email=email)

    session["pending_reset_email"] = email
    flash("A 6-digit password reset OTP has been sent to your email.", "info")
    return redirect(url_for("reset_password"))


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    email = session.get("pending_reset_email") or request.form.get("email", "").strip().lower()

    if not email:
        return redirect(url_for("forgot_password"))

    pending = pending_password_resets.find_one({"email": email})
    if not pending:
        return redirect(url_for("forgot_password"))

    if request.method == "GET":
        return render_template("reset_password.html", email=email)

    raw_otp = request.form.get("otp", "")
    entered_otp = re.sub(r"[^0-9]", "", raw_otp)
    new_password = request.form.get("new_password", "")
    confirm_new_password = request.form.get("confirm_new_password", "")

    if len(entered_otp) != 6:
        return render_template("reset_password.html", email=email, error="Enter a valid 6-digit OTP.")

    if len(new_password) < 6 or len(new_password) > 128:
        return render_template("reset_password.html", email=email, error="New password must be at least 6 characters long.")

    if new_password != confirm_new_password:
        return render_template("reset_password.html", email=email, error="Passwords do not match.")

    if time.time() > pending["expires_at"]:
        pending_password_resets.delete_one({"email": email})
        return render_template("forgot_password.html", error="OTP expired. Please request a new OTP to reset your password.", email=email)

    if pending.get("attempts", 0) >= MAX_OTP_ATTEMPTS:
        pending_password_resets.delete_one({"email": email})
        return render_template("forgot_password.html", error="Maximum OTP attempts reached. Please request a new OTP.", email=email)

    expected_otp = str(pending.get("otp", "")).strip()
    expected_hash = str(pending.get("otp_hash", "")).strip()

    is_valid = (
        (entered_otp == expected_otp if expected_otp else False)
        or (hmac.compare_digest(hash_otp(entered_otp), expected_hash) if expected_hash else False)
    )

    if not is_valid:
        pending_password_resets.update_one({"email": email}, {"$inc": {"attempts": 1}})
        remaining = MAX_OTP_ATTEMPTS - pending.get("attempts", 0) - 1
        if remaining <= 0:
            pending_password_resets.delete_one({"email": email})
            return render_template("forgot_password.html", error="Maximum OTP attempts reached. Please request a new OTP.")
        return render_template("reset_password.html", email=email, error=f"Incorrect OTP. You have {remaining} attempts remaining.")

    # Update student's password in MongoDB
    users.update_one(
        {"email": email, "role": "student"},
        {"$set": {"password_hash": generate_password_hash(new_password)}}
    )

    pending_password_resets.delete_one({"email": email})
    session.pop("pending_reset_email", None)

    flash("🎉 Password reset successfully! Please log in with your new password.", "success")
    return redirect(url_for("login"))


@app.route("/resend-reset-otp", methods=["POST"])
def resend_reset_otp():
    email = session.get("pending_reset_email") or request.form.get("email", "").strip().lower()
    if not email:
        return redirect(url_for("forgot_password"))

    pending = pending_password_resets.find_one({"email": email})
    if not pending:
        return redirect(url_for("forgot_password"))

    if time.time() - pending.get("last_sent_at", 0) < OTP_RESEND_WAIT:
        return render_template("reset_password.html", email=email, error="Please wait 60 seconds before requesting another OTP.")

    otp = str(secrets.randbelow(900000) + 100000)
    try:
        send_otp_email(email, otp, purpose="password_reset")
    except Exception as e:
        print("Resend reset OTP error:", e)
        return render_template("reset_password.html", email=email, error="Unable to resend OTP. Please try again.")

    pending_password_resets.update_one(
        {"email": email},
        {"$set": {
            "otp": otp,
            "otp_hash": hash_otp(otp),
            "expires_at": time.time() + OTP_EXPIRY,
            "last_sent_at": time.time(),
            "attempts": 0
        }}
    )

    return render_template("reset_password.html", email=email, message="A new OTP has been sent to your email address.")


# Universal Dashboard Router
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    role = session.get("user_role")
    if role == "admin":
        return redirect(url_for("admin_dashboard"))
    elif role == "dept_rep":
        return redirect(url_for("dept_rep_dashboard"))
    elif role == "coordinator":
        return redirect(url_for("coordinator_dashboard"))
    else:
        return redirect(url_for("student_dashboard"))


# =========================================================
# STUDENT DASHBOARD & EVENT REGISTRATION
# =========================================================

@app.route("/student/dashboard")
def student_dashboard():
    if "user_id" not in session or session.get("user_role") != "student":
        return redirect(url_for("login"))

    # Student info
    student_user = None
    try:
        student_user = users.find_one({"_id": ObjectId(session["user_id"])})
    except Exception:
        pass

    student_dept = session.get("user_department") or (student_user.get("department") if student_user else "") or get_dept_from_usn(session.get("user_usn", ""))
    if not student_dept:
        student_dept = "CSE"

    # All approved, completed, and cancelled events
    all_events = list(events.find({"status": {"$in": ["approved", "completed", "cancelled"]}}).sort("created_at", -1))

    # Run completion check
    for ev in all_events:
        check_and_update_event_completion(ev)

    # Annotate eligibility & branch scope label
    for ev in all_events:
        ev["is_eligible"] = is_student_eligible_for_event(student_dept, ev)
        is_completed = (ev.get("status") == "completed" or ev.get("event_status") == "completed")
        is_cancelled = (ev.get("status") == "cancelled" or ev.get("event_status") == "cancelled")
        ev["is_completed"] = is_completed
        ev["is_cancelled"] = is_cancelled
        ev["registration_open"] = (not is_completed) and (not is_cancelled) and (ev.get("status") == "approved")

        scope = ev.get("participation_scope", "entire_college")
        org_dept = ev.get("organizing_department") or "CSE"
        if scope == "own_department":
            ev["branch_scope_label"] = f"Specific Branch ({org_dept})"
            ev["is_all_branches"] = False
        elif scope == "selected_departments":
            allowed = list(ev.get("allowed_departments", []))
            if org_dept and org_dept not in allowed:
                allowed.append(org_dept)
            ev["branch_scope_label"] = f"Specific Branches ({', '.join(allowed)})" if allowed else f"Specific Branch ({org_dept})"
            ev["is_all_branches"] = False
        else:
            ev["branch_scope_label"] = "All Branches (Entire College)"
            ev["is_all_branches"] = True

    events_by_id = {str(ev["_id"]): ev for ev in all_events}

    stu_usn = (session.get("user_usn") or (student_user.get("usn") if student_user else "") or "").strip().upper()
    reg_or = [{"student_id": session["user_id"]}]
    if stu_usn:
        reg_or.extend([
            {"participant_usn": {"$regex": f"^{re.escape(stu_usn)}$", "$options": "i"}},
            {"team_members.usn": {"$regex": f"^{re.escape(stu_usn)}$", "$options": "i"}}
        ])
    my_regs = list(event_registrations.find({"$or": reg_or}).sort("registered_at", -1))
    for r in my_regs:
        r["registered_by_other"] = (str(r.get("student_id")) != str(session["user_id"]))
        r["registered_by_name"] = r.get("participant_name") or r.get("student_name") or "Team Leader"
        r["registered_by_usn"] = r.get("participant_usn") or r.get("student_usn") or ""
        ev_obj = events_by_id.get(str(r.get("event_id")))
        r["is_completed"] = bool(ev_obj and ev_obj.get("is_completed"))
        r["is_cancelled"] = bool(ev_obj and ev_obj.get("is_cancelled"))
    registered_ids = [str(r.get("event_id")) for r in my_regs]
    my_regs_by_event = {str(r.get("event_id")): r for r in my_regs}

    # Completed events with published results:
    # Only visible if published AND student is eligible under participation scope!
    completed_events_with_results = []
    for ev in all_events:
        is_completed = (ev.get("status") == "completed" or ev.get("event_status") == "completed" or ev.get("results_announced"))
        if is_completed and ev.get("results"):
            res = ev.get("results", {})
            if (res.get("status") == "published" or ev.get("results_announced")) and is_student_eligible_for_event(student_dept, ev):
                completed_events_with_results.append(ev)

    recent_notifications = list(
        notifications.find({
            "type": {"$in": ["new_event", "result_announcement", "event_update"]},
            "recipient_usns": stu_usn
        }).sort("created_at", -1).limit(15)
    )

    return render_template(
        "student_dashboard.html",
        approved_events=[e for e in all_events if e.get("status") != "completed"],
        all_events=all_events,
        events_by_id=events_by_id,
        completed_events=completed_events_with_results,
        my_registered_events=my_regs,
        registered_ids=registered_ids,
        my_regs_by_event=my_regs_by_event,
        recent_notifications=recent_notifications,
        student_department=student_dept,
        standard_departments=STANDARD_DEPARTMENTS
    )


def _validate_and_collect_registration(event, reg_name, reg_usn, num_participants, team_names, team_usns, exclude_reg_id=None, return_field=False):
    """Validate primary/team USNs, eligibility, and duplicates."""
    def _err(field, msg):
        return (None, msg, field) if return_field else (None, msg)

    usn_pattern = r'^4[A-Za-z]{2}\d{2}[A-Za-z]{2,3}\d{3}[A-Za-z]*$'

    if not reg_name:
        return _err("reg_name", "⚠️ Please enter the primary participant name.")

    if not re.fullmatch(usn_pattern, reg_usn, re.IGNORECASE):
        return _err("reg_usn", f"⚠️ Invalid USN format for Participant 1 ('{reg_usn}'). Must be in valid college USN format (e.g. 4HG24CS001).")

    registered_primary = users.find_one({"role": "student", "usn": {"$regex": f"^{re.escape(reg_usn)}$", "$options": "i"}})
    if not registered_primary:
        return _err("reg_usn", f"⚠️ Participant 1 USN ('{reg_usn}') is not registered or not valid.")
    if (registered_primary.get("name") or "").strip().lower() != reg_name.strip().lower():
        return _err("reg_name", f"⚠️ Participant 1 Name ('{reg_name}') does not match the registered student name for USN '{reg_usn}'.")

    submitted_usns = {reg_usn: reg_name}
    team_members = []

    if num_participants > 1:
        for idx in range(num_participants - 1):
            t_name = team_names[idx].strip() if idx < len(team_names) else ""
            t_usn = team_usns[idx].strip().upper() if idx < len(team_usns) else ""

            p_num = idx + 2
            if not t_name:
                return _err(f"team_name_{p_num}", f"⚠️ Please enter the full name for Participant {p_num}.")

            if not t_usn or not re.fullmatch(usn_pattern, t_usn, re.IGNORECASE):
                return _err(f"team_usn_{p_num}", f"⚠️ Participant {p_num} USN ('{t_usn}') is not registered or not valid.")

            registered_member = users.find_one({"role": "student", "usn": {"$regex": f"^{re.escape(t_usn)}$", "$options": "i"}})
            if not registered_member:
                return _err(f"team_usn_{p_num}", f"⚠️ Participant {p_num} USN ('{t_usn}') is not registered or not valid.")

            if (registered_member.get("name") or "").strip().lower() != t_name.strip().lower():
                return _err(f"team_name_{p_num}", f"⚠️ Participant {p_num} Name ('{t_name}') does not match the registered student name for USN '{t_usn}'.")

            if t_usn in submitted_usns:
                return _err(f"team_usn_{p_num}", f"⚠️ Duplicate USN entered: '{t_usn}'. Each participant in the registration must have a unique USN.")

            submitted_usns[t_usn] = t_name
            team_members.append({"name": t_name, "usn": t_usn})

    # Scope verification: Check that ALL submitted participant USNs belong to eligible departments
    for u, n in submitted_usns.items():
        u_dept = get_dept_from_usn(u)
        if not is_student_eligible_for_event(u_dept, event):
            org_dept = event.get("organizing_department", "CSE")
            f_key = "reg_usn" if u == reg_usn else next((f"team_usn_{i+2}" for i, m in enumerate(team_members) if m["usn"] == u), "reg_usn")
            return _err(f_key, f"⚠️ Registration restricted! Participant {n} ({u}) belongs to {u_dept}, which is not eligible for this event organized by {org_dept}.")

    # Check if ANY of the submitted USNs are already registered in ANY other registration for this event
    existing_regs = list(event_registrations.find({"$or": [{"event_id": str(event["_id"])}, {"event_id": event["_id"]}]}))
    for ereg in existing_regs:
        if exclude_reg_id and str(ereg.get("_id")) == str(exclude_reg_id):
            continue

        main_usn = (ereg.get("participant_usn") or ereg.get("student_usn") or "").upper()
        main_name = ereg.get("participant_name") or ereg.get("student_name") or "Registered Member"

        if main_usn in submitted_usns:
            f_key = "reg_usn" if main_usn == reg_usn else next((f"team_usn_{i+2}" for i, m in enumerate(team_members) if m["usn"] == main_usn), "reg_usn")
            return _err(f_key, f"⚠️ Already registered for this event! {main_name} ({main_usn}) is already registered.")

        for tm in ereg.get("team_members", []):
            tm_usn = (tm.get("usn") or "").upper()
            tm_name = tm.get("name") or "Registered Member"
            if tm_usn in submitted_usns:
                f_key = "reg_usn" if tm_usn == reg_usn else next((f"team_usn_{i+2}" for i, m in enumerate(team_members) if m["usn"] == tm_usn), "reg_usn")
                return _err(f_key, f"⚠️ Already registered for this event! {tm_name} ({tm_usn}) was registered by {main_name} ({main_usn}).")

    return (team_members, None, None) if return_field else (team_members, None)


@app.route("/student/events/<event_id>/validate-registration", methods=["POST"])
def validate_student_registration_ajax(event_id):
    if "user_id" not in session or session.get("user_role") != "student":
        return jsonify({"ok": False, "field": "general", "error": "Please log in as a student."}), 401

    try:
        event = events.find_one({"_id": ObjectId(event_id), "status": "approved"})
    except Exception:
        event = None

    if not event:
        return jsonify({"ok": False, "field": "general", "error": "Event not found or not open for registration."})

    reg_name = request.form.get("reg_name", "").strip()
    reg_usn = request.form.get("reg_usn", "").strip().upper()
    reg_phone = request.form.get("reg_phone", "").strip()

    if not reg_phone or len(re.sub(r"\D", "", reg_phone)) < 10:
        return jsonify({"ok": False, "field": "reg_phone", "error": "⚠️ Please enter a valid 10-digit phone number."})

    try:
        num_participants = int(request.form.get("num_participants", 1) or 1)
    except (ValueError, TypeError):
        num_participants = 1

    if not (1 <= num_participants <= 10):
        return jsonify({"ok": False, "field": "general", "error": "Number of participants must be between 1 and 10."})

    team_names = request.form.getlist("team_name[]")
    team_usns = request.form.getlist("team_usn[]")
    _, err_msg, err_field = _validate_and_collect_registration(
        event, reg_name, reg_usn, num_participants, team_names, team_usns, return_field=True
    )
    if err_msg:
        return jsonify({"ok": False, "field": err_field or "general", "error": err_msg})

    return jsonify({"ok": True})


@app.route("/student/events/<event_id>/register", methods=["POST"])
def register_for_event(event_id):
    if "user_id" not in session or session.get("user_role") != "student":
        return redirect(url_for("login"))

    try:
        event = events.find_one({"_id": ObjectId(event_id), "status": "approved"})
    except Exception:
        event = None

    if not event:
        flash("Event not found or not currently open for registration.", "danger")
        return redirect(url_for("student_dashboard"))

    # Completion check: Disable registrations once event has completed
    if check_and_update_event_completion(event):
        flash("⚠️ Registration closed. This event has already completed.", "warning")
        return redirect(url_for("student_dashboard"))

    # Extract primary registrant fields
    reg_name = request.form.get("reg_name", "").strip() or session.get("user_name", "")
    reg_usn = request.form.get("reg_usn", "").strip().upper() or session.get("user_usn", "")
    reg_phone = request.form.get("reg_phone", "").strip() or session.get("user_phone", "")

    # Primary registrant scope & eligibility check
    student_dept = session.get("user_department") or get_dept_from_usn(reg_usn) or "CSE"
    if not is_student_eligible_for_event(student_dept, event):
        org_dept = event.get("organizing_department", "CSE")
        scope = event.get("participation_scope", "entire_college").replace("_", " ").title()
        flash(f"⚠️ Registration restricted! This event is organized by {org_dept} with scope '{scope}'. Students from {student_dept} are not eligible to register.", "danger")
        return redirect(url_for("student_dashboard"))

    try:
        num_participants = int(request.form.get("num_participants", 1) or 1)
    except (ValueError, TypeError):
        num_participants = 1

    participation_mode = event.get("participation_mode", "both")
    if participation_mode == "single":
        num_participants = 1
    elif participation_mode == "team" and num_participants < 2:
        flash("This is a team event. Minimum 2 participants are required.", "danger")
        return redirect(url_for("student_dashboard"))

    if not (1 <= num_participants <= 10):
        flash("Number of participants must be between 1 and 10.", "danger")
        return redirect(url_for("student_dashboard"))

    team_name = request.form.get("team_name", "").strip()
    if num_participants > 1 and not team_name:
        flash("Please enter a Team Name for team participation.", "danger")
        return redirect(url_for("student_dashboard"))

    # 1. Check if logged-in student's account is already registered for this event
    already_self = event_registrations.find_one({
        "event_id": str(event["_id"]),
        "student_id": session["user_id"]
    })
    if already_self:
        already_name = already_self.get("participant_name") or session.get("user_name")
        already_usn = already_self.get("participant_usn") or session.get("user_usn")
        flash(f"⚠️ User already registered with this student's name ({already_name}) and USN ({already_usn}) for this event!", "warning")
        return redirect(url_for("student_dashboard"))

    team_names = request.form.getlist("team_name[]")
    team_usns = request.form.getlist("team_usn[]")
    team_members, err_msg = _validate_and_collect_registration(
        event, reg_name, reg_usn, num_participants, team_names, team_usns
    )
    if err_msg:
        flash(err_msg, "danger")
        return redirect(url_for("student_dashboard"))

    # Collect any custom student input box responses
    custom_resp_labels = request.form.getlist("custom_response_label[]")
    custom_resp_values = request.form.getlist("custom_response_value[]")
    custom_responses = []
    for lbl, val in zip(custom_resp_labels, custom_resp_values):
        l_clean = lbl.strip()
        v_clean = val.strip()
        if l_clean and v_clean:
            custom_responses.append({"label": l_clean, "value": v_clean})

    # Register student & team members
    event_registrations.insert_one({
        "event_id": str(event["_id"]),
        "event_title": event.get("title", "Event"),
        "event_date": event.get("date", ""),
        "event_venue": event.get("venue", ""),
        "student_id": session["user_id"],
        "student_name": session.get("user_name"),
        "student_email": session.get("user_email"),
        "student_phone": reg_phone,
        "participant_name": reg_name,
        "participant_usn": reg_usn,
        "num_participants": num_participants,
        "team_name": team_name if num_participants > 1 else "",
        "team_members": team_members,
        "custom_responses": custom_responses,
        "registered_at": time.time()
    })

    # Increment registered count on the event
    events.update_one(
        {"_id": ObjectId(event_id)},
        {"$inc": {"registered_count": 1}}
    )

    flash(f"🎉 Successfully registered for {event.get('title')}! Entry pass is generated for {reg_name} ({reg_usn}).", "success")
    return redirect(url_for("student_dashboard"))


@app.route("/student/events/<event_id>/modify", methods=["POST"])
def student_modify_registration(event_id):
    if "user_id" not in session or session.get("user_role") != "student":
        return redirect(url_for("login"))

    try:
        event = events.find_one({"_id": ObjectId(event_id)})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("student_dashboard"))

    if check_and_update_event_completion(event) or event.get("status") in ("completed", "cancelled") or event.get("event_status") in ("completed", "cancelled"):
        flash("⚠️ Cannot modify registration because this event is already completed or cancelled.", "warning")
        return redirect(url_for("student_dashboard"))

    reg = event_registrations.find_one({
        "event_id": str(event_id),
        "student_id": session["user_id"]
    })
    if not reg:
        flash("Registration not found.", "danger")
        return redirect(url_for("student_dashboard"))

    reg_name = request.form.get("reg_name", "").strip() or reg.get("participant_name", "")
    reg_usn = request.form.get("reg_usn", "").strip().upper() or reg.get("participant_usn", "")
    reg_phone = request.form.get("reg_phone", "").strip() or reg.get("student_phone", "")

    try:
        num_participants = int(request.form.get("num_participants", 1) or 1)
    except (ValueError, TypeError):
        num_participants = 1

    participation_mode = event.get("participation_mode", "both")
    if participation_mode == "single":
        num_participants = 1
    elif participation_mode == "team" and num_participants < 2:
        flash("This is a team event. Minimum 2 participants are required.", "danger")
        return redirect(url_for("student_dashboard"))

    if not (1 <= num_participants <= 10):
        flash("Number of participants must be between 1 and 10.", "danger")
        return redirect(url_for("student_dashboard"))

    team_name = request.form.get("team_name", "").strip()
    if num_participants > 1 and not team_name:
        flash("Please enter a Team Name for team participation.", "danger")
        return redirect(url_for("student_dashboard"))

    team_names = request.form.getlist("team_name[]")
    team_usns = request.form.getlist("team_usn[]")
    team_members, err_msg = _validate_and_collect_registration(
        event, reg_name, reg_usn, num_participants, team_names, team_usns, exclude_reg_id=reg["_id"]
    )
    if err_msg:
        flash(err_msg, "danger")
        return redirect(url_for("student_dashboard"))

    event_registrations.update_one(
        {"_id": reg["_id"]},
        {"$set": {
            "participant_name": reg_name,
            "participant_usn": reg_usn,
            "student_phone": reg_phone,
            "num_participants": num_participants,
            "team_name": team_name if num_participants > 1 else "",
            "team_members": team_members,
            "updated_at": time.time()
        }}
    )
    flash(f"✏️ Registration details updated for {event.get('title')}.", "success")
    return redirect(url_for("student_dashboard"))


@app.route("/student/events/<event_id>/cancel", methods=["POST"])
def cancel_event_registration(event_id):
    if "user_id" not in session or session.get("user_role") != "student":
        return redirect(url_for("login"))

    flash("⚠️ Registration cancellation is not allowed. You can only modify your registration details.", "warning")
    return redirect(url_for("student_dashboard"))


# =========================================================
# DEPARTMENT REPRESENTATIVE DASHBOARD & EVENT CREATION
# =========================================================

@app.route("/dept-rep/dashboard")
def dept_rep_dashboard():
    if "user_id" not in session or session.get("user_role") != "dept_rep":
        flash("Please log in as a Department Representative.", "warning")
        return redirect(url_for("staff_login"))

    rep_dept = session.get("user_department", "CSE")

    # Update completion for all departmental events
    dept_events = list(events.find({"organizing_department": rep_dept}).sort("created_at", -1))
    for ev in dept_events:
        check_and_update_event_completion(ev)

    active_events = [e for e in dept_events if e.get("status") not in ["completed", "cancelled"]]
    completed_events = [e for e in dept_events if e.get("status") in ["completed", "cancelled"]]

    # Available coordinators
    available_coords = list(users.find({"role": "coordinator"}).sort("name", 1))

    # Students belonging to this department only
    all_students = list(users.find({"role": "student"}).sort("created_at", -1))
    dept_students = [
        s for s in all_students
        if (s.get("department") or get_dept_from_usn(s.get("usn", ""))).upper() == rep_dept.upper()
    ]

    return render_template(
        "dept_rep_dashboard.html",
        rep_department=rep_dept,
        active_events=active_events,
        completed_events=completed_events,
        coordinators=available_coords,
        dept_students=dept_students,
        standard_departments=STANDARD_DEPARTMENTS
    )


@app.route("/dept-rep/events/create")
def dept_rep_create_event_page():
    if "user_id" not in session or session.get("user_role") != "dept_rep":
        flash("Please log in as a Department Representative.", "warning")
        return redirect(url_for("staff_login"))

    rep_dept = session.get("user_department", "CSE")
    available_coords = list(users.find({"role": "coordinator"}).sort("name", 1))

    return render_template(
        "create_event.html",
        rep_department=rep_dept,
        coordinators=available_coords,
        standard_departments=STANDARD_DEPARTMENTS
    )


def parse_max_seats(form, default=100):
    """Return None for 'no seat limit', otherwise a positive int."""
    if form.get("no_seat_limit"):
        return None
    try:
        value = int(form.get("max_seats", default) or default)
        return value if value > 0 else default
    except (ValueError, TypeError):
        return default


def _extract_custom_fields(form):
    """Extract custom boxes with label (reference), value/hint, and box_type ('info' or 'student_input')."""
    custom_labels = form.getlist("custom_label[]")
    custom_values = form.getlist("custom_value[]")
    custom_types = form.getlist("custom_type[]")
    custom_refs = form.getlist("custom_reference[]")
    custom_fields = []
    for idx, lbl_raw in enumerate(custom_labels):
        lbl = lbl_raw.strip()
        val = custom_values[idx].strip() if idx < len(custom_values) else ""
        btype = custom_types[idx].strip() if idx < len(custom_types) else "student_input"
        ref = custom_refs[idx].strip() if idx < len(custom_refs) else ""
        if btype not in ("info", "student_input"):
            btype = "student_input"
        if lbl and (val or ref or btype == "student_input"):
            custom_fields.append({
                "label": lbl,
                "value": val,
                "box_type": btype,
                "reference": ref or val
            })
    return custom_fields


def validate_event_date(date_str):
    """Return an error message if the event date is invalid, otherwise None."""
    try:
        parsed = datetime.strptime(date_str, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return "Please pick a valid date from the calendar."
    today = datetime.now().date()
    if parsed < today:
        return "Event date cannot be in the past."
    if parsed.year > today.year + 5:
        return "Event year must be within the next 5 years."
    return None


@app.route("/dept-rep/events/create", methods=["POST"])
def dept_rep_create_event():
    if "user_id" not in session or session.get("user_role") != "dept_rep":
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    rep_dept = session.get("user_department", "CSE")

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "Technical").strip()
    date = request.form.get("date", "").strip()
    time_val = request.form.get("time", "").strip()
    venue = request.form.get("venue", "").strip()
    deadline = request.form.get("deadline", "").strip()
    max_seats = parse_max_seats(request.form)
    description = request.form.get("description", "").strip()

    # Scope
    participation_scope = request.form.get("participation_scope", "entire_college")
    if participation_scope not in ["own_department", "selected_departments", "entire_college"]:
        participation_scope = "entire_college"

    participation_mode = request.form.get("participation_mode", "both").strip()
    if participation_mode not in ["both", "single", "team"]:
        participation_mode = "both"

    allowed_departments = []
    if participation_scope == "selected_departments":
        allowed_departments = request.form.getlist("allowed_departments[]")
        if rep_dept not in allowed_departments:
            allowed_departments.append(rep_dept)
    elif participation_scope == "own_department":
        allowed_departments = [rep_dept]
    else:
        allowed_departments = list(STANDARD_DEPARTMENTS)

    # Assigned Coordinator Email & Name (supports coord_name[]/coord_email[] from form or single fallback)
    coord_names_list = [n.strip() for n in request.form.getlist("coord_name[]") if n.strip()]
    coord_emails_list = [e.strip().lower() for e in request.form.getlist("coord_email[]") if e.strip()]

    coord_name = coord_names_list[0] if coord_names_list else request.form.get("coordinator_name", "").strip()
    coord_email = coord_emails_list[0] if coord_emails_list else request.form.get("coordinator_email", "").strip().lower()

    if not title or not date or not description or not coord_name or not coord_email:
        flash("Please fill in all required fields (Title, Date, Description, Coordinator Name & Email).", "warning")
        return redirect(url_for("dept_rep_dashboard"))

    date_error = validate_event_date(date)
    if date_error:
        flash(date_error, "warning")
        return redirect(url_for("dept_rep_dashboard"))

    if not re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", coord_email):
        flash("Please enter a valid coordinator email address.", "warning")
        return redirect(url_for("dept_rep_dashboard"))

    # Block duplicate submissions (double-click or repeated POST) of the same event
    duplicate = events.find_one({
        "title": title,
        "date": date,
        "organizing_department": rep_dept,
        "created_by_rep_id": session["user_id"],
        "created_at": {"$gte": time.time() - 120},
    })
    if duplicate:
        flash(f"Event '{title}' was already created. Duplicate submission ignored.", "info")
        return redirect(url_for("dept_rep_dashboard"))

    # Create/resolve all assigned coordinators and generate a unique secret key for each
    coord_pairs = []
    if coord_names_list or coord_emails_list:
        for idx, c_email in enumerate(coord_emails_list):
            c_name = coord_names_list[idx] if idx < len(coord_names_list) else coord_name
            if re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", c_email):
                coord_pairs.append((c_name or c_email.split("@")[0], c_email))
    if not coord_pairs:
        coord_pairs = [(coord_name, coord_email)]

    student_coord_passcode = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
    assigned_coordinators = []
    for c_name, c_email in coord_pairs:
        cu = users.find_one({"email": c_email, "role": "coordinator"})
        if not cu:
            c_pass = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
            users.insert_one({
                "name": c_name,
                "email": c_email,
                "role": "coordinator",
                "department": rep_dept,
                "password_hash": generate_password_hash(c_pass),
                "email_verified": True,
                "created_at": time.time()
            })
            cu = users.find_one({"email": c_email, "role": "coordinator"})
        c_raw_key = generate_event_security_key()
        assigned_coordinators.append({
            "id": str(cu["_id"]) if cu else "",
            "name": cu.get("name", c_name) if cu else c_name,
            "email": c_email,
            "security_key_raw": c_raw_key,
            "security_key_hash": hash_security_key(c_raw_key),
        })

    primary_coord = assigned_coordinators[0]
    coord_user = users.find_one({"email": primary_coord["email"], "role": "coordinator"})
    raw_security_key = primary_coord["security_key_raw"]
    key_hash = primary_coord["security_key_hash"]

    # Extract dynamic custom fields
    custom_fields = _extract_custom_fields(request.form)

    event_doc = {
        "title": title,
        "category": category,
        "date": date,
        "time": time_val,
        "venue": venue or "Campus Venue TBD",
        "deadline": deadline,
        "max_seats": max_seats,
        "description": description,
        "organizing_department": rep_dept,
        "participation_scope": participation_scope,
        "participation_mode": participation_mode,
        "allowed_departments": allowed_departments,
        "assigned_coordinators": assigned_coordinators,
        "assigned_coordinator_id": primary_coord["id"],
        "coordinator_id": primary_coord["id"] or session["user_id"],
        "coordinator_name": ", ".join(c["name"] for c in assigned_coordinators),
        "coordinator_email": primary_coord["email"],
        "student_coord_passcode": student_coord_passcode,
        "coordinator_contact": coord_user.get("phone", "") if coord_user else "",
        "custom_fields": custom_fields,
        "security_key_hash": key_hash,
        "security_key_raw": raw_security_key,
        "security_key_display": raw_security_key[:4] + "****" + raw_security_key[-4:],
        "status": "pending",
        "event_status": "upcoming",
        "created_by_rep_id": session["user_id"],
        "created_at": time.time(),
        "registered_count": 0,
        "results_announced": False,
        "activity_log": [{
            "action": "event_created",
            "by": session.get("user_name"),
            "role": "dept_rep",
            "timestamp": time.time(),
            "details": f"Created event with scope {participation_scope}"
        }]
    }

    insert_res = events.insert_one(event_doc)
    event_id_str = str(insert_res.inserted_id)
    event_doc["_id"] = insert_res.inserted_id

    # Email unique security key to ALL assigned coordinators
    email_sent_any = False
    for ac in assigned_coordinators:
        sent = send_event_security_key_email(
            ac["email"],
            ac["name"],
            title,
            event_id_str,
            ac["security_key_raw"]
        )
        if sent:
            email_sent_any = True

    notifications.insert_one({
        "type": "coordinator_assignment",
        "event_id": event_id_str,
        "event_title": title,
        "coordinator_email": coord_email,
        "message": f"🔑 You have been assigned as Coordinator for '{title}'. Check your email for the Event Security Key.",
        "created_at": time.time()
    })

    if email_sent_any:
        flash(f"✨ Event '{title}' submitted for {rep_dept}! Awaiting admin approval. Security key emailed to {coord_name} ({coord_email}).", "success")
    else:
        flash(f"✨ Event '{title}' submitted for {rep_dept}! Awaiting admin approval. (Note: Security key email could not be delivered to {coord_email}; please check mail settings or use Regenerate Key.)", "warning")
    return redirect(url_for("dept_rep_dashboard"))


@app.route("/dept-rep/events/<event_id>/delete", methods=["POST"])
def dept_rep_delete_event(event_id):
    if "user_id" not in session or session.get("user_role") != "dept_rep":
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
    except Exception:
        flash("Invalid event ID.", "danger")
        return redirect(url_for("dept_rep_dashboard"))

    event = events.find_one({"_id": obj_id})
    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("dept_rep_dashboard"))

    if (event.get("organizing_department") or "").upper() != (session.get("user_department") or "").upper():
        flash("Unauthorized: You can only delete events in your department.", "danger")
        return redirect(url_for("dept_rep_dashboard"))

    if check_and_update_event_completion(event):
        flash("Cannot delete a completed event. Event records must be preserved.", "warning")
        return redirect(url_for("dept_rep_dashboard"))

    events.delete_one({"_id": obj_id})
    event_registrations.delete_many({"$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]})
    flash(f"Event '{event.get('title', '')}' deleted.", "info")
    return redirect(url_for("dept_rep_dashboard"))


@app.route("/dept-rep/events/<event_id>/regenerate-key", methods=["POST"])
def dept_rep_regenerate_key(event_id):
    if "user_id" not in session or session.get("user_role") != "dept_rep":
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    rep_dept = session.get("user_department", "CSE")

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id, "organizing_department": rep_dept})
    except Exception:
        event = None

    if not event:
        flash("Event not found or access denied.", "danger")
        return redirect(url_for("dept_rep_dashboard"))

    if check_and_update_event_completion(event):
        flash("⚠️ Cannot regenerate security key for a completed event.", "warning")
        return redirect(url_for("dept_rep_dashboard"))

    new_raw_key = generate_event_security_key()
    new_hash = hash_security_key(new_raw_key)

    events.update_one(
        {"_id": obj_id},
        {
            "$set": {
                "security_key_hash": new_hash,
                "security_key_raw": new_raw_key,
                "security_key_display": new_raw_key[:4] + "****" + new_raw_key[-4:],
                "key_regenerated_at": time.time()
            },
            "$push": {
                "activity_log": {
                    "action": "security_key_regenerated",
                    "by": session.get("user_name"),
                    "role": "dept_rep",
                    "timestamp": time.time()
                }
            }
        }
    )

    coord_email = event.get("coordinator_email")
    coord_name = event.get("coordinator_name", "Coordinator")
    key_sent = False
    if coord_email:
        key_sent = send_event_security_key_email(
            coord_email,
            coord_name,
            event.get("title", "Campus Event"),
            str(event_id),
            new_raw_key
        )

    if key_sent:
        flash(f"🔑 Security key regenerated for '{event.get('title')}'. Previous key is immediately invalidated. New key emailed to {coord_name} ({coord_email}).", "success")
    else:
        flash(f"🔑 Security key regenerated for '{event.get('title')}', but email delivery to {coord_email or 'coordinator'} failed.", "warning")
    return redirect(url_for("dept_rep_dashboard"))


@app.route("/dept-rep/coordinators/add", methods=["POST"])
def dept_rep_add_coordinator():
    if "user_id" not in session or session.get("user_role") not in ["dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    redirect_to = "dept_rep_dashboard" if session.get("user_role") == "dept_rep" else "admin_dashboard"
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    dept = request.form.get("department", session.get("user_department", "CSE")).strip()
    password = request.form.get("password", "").strip() or "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))

    if not name or not email or not re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email):
        flash("Please provide a valid coordinator name and email address.", "warning")
        return redirect(url_for(redirect_to))

    if users.find_one({"email": email}):
        flash(f"⚠️ An account with email '{email}' already exists.", "warning")
        return redirect(url_for(redirect_to))

    users.insert_one({
        "name": name,
        "email": email,
        "phone": phone,
        "department": dept,
        "role": "coordinator",
        "password_hash": generate_password_hash(password),
        "email_verified": True,
        "created_at": time.time()
    })
    flash(f"✅ Coordinator '{name}' ({email}) added successfully!", "success")
    return redirect(url_for(redirect_to))


@app.route("/dept-rep/coordinators/<coord_id>/edit", methods=["POST"])
def dept_rep_edit_coordinator(coord_id):
    if "user_id" not in session or session.get("user_role") not in ["dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    redirect_to = "dept_rep_dashboard" if session.get("user_role") == "dept_rep" else "admin_dashboard"
    try:
        obj_id = ObjectId(coord_id)
        coord = users.find_one({"_id": obj_id, "role": "coordinator"})
    except Exception:
        coord = None

    if not coord:
        flash("Coordinator not found.", "danger")
        return redirect(url_for(redirect_to))

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    dept = request.form.get("department", coord.get("department", "CSE")).strip()
    new_password = request.form.get("password", "").strip()

    if not name or not email or not re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email):
        flash("Please provide a valid name and email address.", "warning")
        return redirect(url_for(redirect_to))

    conflict = users.find_one({"email": email, "_id": {"$ne": obj_id}})
    if conflict:
        flash(f"⚠️ Email '{email}' is already used by another account.", "warning")
        return redirect(url_for(redirect_to))

    update_fields = {
        "name": name,
        "email": email,
        "phone": phone,
        "department": dept,
        "updated_at": time.time()
    }
    if new_password:
        update_fields["password_hash"] = generate_password_hash(new_password)

    users.update_one({"_id": obj_id}, {"$set": update_fields})

    # Sync updated coordinator details onto active events assigned to this coordinator
    events.update_many(
        {"$or": [{"assigned_coordinator_id": str(coord_id)}, {"coordinator_id": str(coord_id)}]},
        {"$set": {
            "coordinator_name": name,
            "coordinator_email": email,
            "coordinator_contact": phone
        }}
    )

    flash(f"✏️ Coordinator '{name}' updated successfully!", "success")
    return redirect(url_for(redirect_to))


@app.route("/dept-rep/coordinators/<coord_id>/delete", methods=["POST"])
def dept_rep_delete_coordinator(coord_id):
    if "user_id" not in session or session.get("user_role") not in ["dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    redirect_to = "dept_rep_dashboard" if session.get("user_role") == "dept_rep" else "admin_dashboard"
    try:
        obj_id = ObjectId(coord_id)
        coord = users.find_one({"_id": obj_id, "role": "coordinator"})
    except Exception:
        coord = None

    if not coord:
        flash("Coordinator not found.", "danger")
        return redirect(url_for(redirect_to))

    users.delete_one({"_id": obj_id})
    flash(f"🗑️ Coordinator '{coord.get('name', '')}' removed.", "info")
    return redirect(url_for(redirect_to))


@app.route("/dept-rep/events/<event_id>/send-results", methods=["POST"])
def dept_rep_send_results(event_id):
    if "user_id" not in session or session.get("user_role") not in ["dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    redirect_to = "dept_rep_dashboard" if session.get("user_role") == "dept_rep" else "admin_dashboard"
    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for(redirect_to))

    if session.get("user_role") == "dept_rep" and (event.get("organizing_department", "").upper() != session.get("user_department", "").upper()):
        flash("Unauthorized: You can only send results for your department's events.", "danger")
        return redirect(url_for("dept_rep_dashboard"))

    winner = request.form.get("winner_name", "").strip()
    winner_usn = request.form.get("winner_usn", "").strip().upper()
    runner_up = request.form.get("runner_up_name", "").strip()
    runner_up_usn = request.form.get("runner_up_usn", "").strip().upper()
    third_place = request.form.get("third_place_name", "").strip()
    third_place_usn = request.form.get("third_place_usn", "").strip().upper()
    remarks = request.form.get("remarks", "").strip()
    send_email = request.form.get("send_email", "true") == "true"

    if not winner or not runner_up:
        flash("Please provide at least 1st Place (Winner) and 2nd Place (Runner-up).", "warning")
        return redirect(url_for(redirect_to))

    results_data = {
        "status": "published",
        "winner": winner,
        "winner_usn": winner_usn,
        "runner_up": runner_up,
        "runner_up_usn": runner_up_usn,
        "third_place": third_place,
        "third_place_usn": third_place_usn,
        "remarks": remarks,
        "published_at": time.time(),
        "published_by": session.get("user_name"),
        "last_updated_at": time.time(),
        "last_updated_by": session.get("user_name"),
        "last_updated_by_role": session.get("user_role")
    }

    events.update_one(
        {"_id": obj_id},
        {
            "$set": {
                "results": results_data,
                "results_announced": True,
                "status": "completed",
                "event_status": "completed",
                "completed_at": event.get("completed_at") or time.time(),
                "security_key_hash": None,
                "security_key_display": "EXPIRED"
            },
            "$push": {
                "activity_log": {
                    "action": "results_published",
                    "by": session.get("user_name"),
                    "role": session.get("user_role"),
                    "timestamp": time.time(),
                    "details": f"Results published & sent for completed event"
                }
            }
        }
    )

    notifications.insert_one({
        "event_id": str(event_id),
        "event_title": event.get("title", "Event"),
        "type": "result_announcement",
        "title": f"🏆 Results Announced: {event.get('title')}",
        "recipient_usns": sorted(TEST_NOTIFICATION_USNS),
        "message": f"Official results for '{event.get('title')}' have been published! 1st Place: {winner}" + (f" ({winner_usn})" if winner_usn else ""),
        "results": results_data,
        "created_at": time.time()
    })

    if send_email:
        send_bulk_result_notifications(event_id, event.get("title", "Campus Event"), results_data, event=event)

    flash(f"🏆 Results for '{event.get('title')}' published and sent to registered participants!", "success")
    return redirect(url_for(redirect_to))


# =========================================================
# COORDINATOR DASHBOARD & ASSIGNED EVENTS MANAGEMENT
# =========================================================

@app.route("/coordinator/dashboard")
def coordinator_dashboard():
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin"]:
        return redirect(url_for("staff_login"))

    # Only show events assigned to this coordinator (or all for admin)
    query = {}
    if session.get("user_role") == "coordinator":
        u_id = session["user_id"]
        u_email = (session.get("user_email") or "").lower()
        query = {
            "$or": [
                {"assigned_coordinator_id": u_id},
                {"coordinator_id": u_id},
                {"coordinator_email": u_email},
                {"assigned_coordinators.id": u_id},
                {"assigned_coordinators.email": u_email},
            ]
        }

    all_coord_events = list(events.find(query).sort("created_at", -1))
    for e in all_coord_events:
        check_and_update_event_completion(e)

    active_events = [e for e in all_coord_events if e.get("status") != "completed"]
    completed_events = [e for e in all_coord_events if e.get("status") == "completed"]

    pending_count = sum(1 for e in all_coord_events if e.get("status") == "pending")
    approved_count = sum(1 for e in all_coord_events if e.get("status") == "approved")
    total_registrations = sum(e.get("registered_count", 0) for e in all_coord_events)

    # Assigned coordinators can modify events assigned to them directly
    unlocked_events = list({str(e["_id"]) for e in all_coord_events} | set(session.get("unlocked_events") or []))
    session["unlocked_events"] = unlocked_events
    session.modified = True

    return render_template(
        "coordinator_dashboard.html",
        events=all_coord_events,
        active_events=active_events,
        completed_events=completed_events,
        unlocked_events=unlocked_events,
        pending_count=pending_count,
        approved_count=approved_count,
        total_registrations=total_registrations,
        standard_departments=STANDARD_DEPARTMENTS
    )


@app.route("/coordinator/events/add", methods=["POST"])
def coordinator_add_event():
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin"]:
        return redirect(url_for("staff_login"))

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "General").strip()
    date = request.form.get("date", "").strip()
    time_val = request.form.get("time", "").strip()
    venue = request.form.get("venue", "").strip()
    deadline = request.form.get("deadline", "").strip()
    max_seats = parse_max_seats(request.form)
    contact = request.form.get("coordinator_contact", "").strip() or session.get("user_phone", "")
    description = request.form.get("description", "").strip()
    org_dept = request.form.get("organizing_department", session.get("user_department", "CSE")).strip()
    participation_scope = request.form.get("participation_scope", "entire_college").strip()
    participation_mode = request.form.get("participation_mode", "both").strip()
    if participation_mode not in ["both", "single", "team"]:
        participation_mode = "both"
    allowed_departments = request.form.getlist("allowed_departments[]") if participation_scope == "selected_departments" else [org_dept]

    if not title or not date or not description:
        flash("Please complete the required fields (Title, Date, Description).", "warning")
        return redirect(url_for("coordinator_dashboard"))

    date_error = validate_event_date(date)
    if date_error:
        flash(date_error, "warning")
        return redirect(url_for("coordinator_dashboard"))

    custom_fields = _extract_custom_fields(request.form)

    raw_security_key = generate_event_security_key()
    key_hash = hash_security_key(raw_security_key)

    event_doc = {
        "title": title,
        "category": category,
        "date": date,
        "time": time_val,
        "venue": venue or "Campus Venue TBD",
        "deadline": deadline,
        "max_seats": max_seats,
        "coordinator_contact": contact,
        "description": description,
        "organizing_department": org_dept,
        "participation_scope": participation_scope,
        "participation_mode": participation_mode,
        "allowed_departments": allowed_departments,
        "custom_fields": custom_fields,
        "assigned_coordinator_id": session["user_id"],
        "coordinator_id": session["user_id"],
        "coordinator_name": session.get("user_name"),
        "coordinator_email": session.get("user_email"),
        "security_key_hash": key_hash,
        "security_key_raw": raw_security_key,
        "security_key_display": raw_security_key[:4] + "****" + raw_security_key[-4:],
        "status": "pending",
        "event_status": "upcoming",
        "created_at": time.time(),
        "registered_count": 0,
        "results_announced": False,
        "activity_log": [{
            "action": "event_created",
            "by": session.get("user_name"),
            "role": session.get("user_role"),
            "timestamp": time.time()
        }]
    }

    insert_res = events.insert_one(event_doc)
    event_doc["_id"] = insert_res.inserted_id

    if session.get("user_email"):
        send_event_security_key_email(
            session.get("user_email"),
            session.get("user_name", "Coordinator"),
            title,
            str(insert_res.inserted_id),
            raw_security_key
        )

    flash(f"✨ Event '{title}' submitted! Sent to Administrator for approval.", "success")
    return redirect(url_for("coordinator_dashboard"))


@app.route("/coordinator/events/<event_id>/verify-key", methods=["POST"])
def coordinator_verify_security_key(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin"]:
        return jsonify({"success": False, "message": "Unauthorized access."}), 403

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        return jsonify({"success": False, "message": "Invalid event ID."}), 400

    if not event:
        return jsonify({"success": False, "message": "Event not found."}), 404

    if check_and_update_event_completion(event):
        return jsonify({"success": False, "message": "Event has ended and is marked completed. Management access is locked."}), 400

    if event.get("status") != "approved":
        return jsonify({"success": False, "message": "Event is not yet approved by Administrator."}), 400

    # Verify coordinator assignment
    if session.get("user_role") == "coordinator":
        is_assigned = (
            event.get("assigned_coordinator_id") == session["user_id"] or
            event.get("coordinator_id") == session["user_id"] or
            (event.get("coordinator_email") and event.get("coordinator_email").lower() == session.get("user_email", "").lower())
        )
        if not is_assigned:
            return jsonify({"success": False, "message": "Access Denied: You are not assigned to manage this event."}), 403

    entered_key = request.form.get("security_key", "").strip().upper()
    if not entered_key:
        return jsonify({"success": False, "message": "Please enter the event security key."}), 400

    hashed_input = hash_security_key(entered_key)
    actual_hash = event.get("security_key_hash")

    if not actual_hash or not hmac.compare_digest(hashed_input, actual_hash):
        return jsonify({"success": False, "message": "Invalid security key. Please check the key sent to your registered email."}), 401

    if "unlocked_events" not in session or not isinstance(session["unlocked_events"], list):
        session["unlocked_events"] = []

    if str(event_id) not in session["unlocked_events"]:
        session["unlocked_events"].append(str(event_id))
        session.modified = True

    return jsonify({"success": True, "message": "Security key verified successfully! Event management unlocked."})


@app.route("/coordinator/events/<event_id>/results/save", methods=["POST"])
def coordinator_save_results(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin"]:
        flash("Unauthorized access.", "danger")
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("coordinator_dashboard"))

    # Allow publishing/sending results even after event completion, but block draft-only edits on already-completed events that have published results
    is_completed = check_and_update_event_completion(event)
    action = request.form.get("action", "draft")  # draft or publish
    if is_completed and action == "draft":
        flash("⚠️ Event has completed. You can only publish/send final results now.", "warning")
        return redirect(url_for("coordinator_dashboard"))

    # Assignment verification
    if session.get("user_role") == "coordinator":
        is_assigned = (
            event.get("assigned_coordinator_id") == session["user_id"] or
            event.get("coordinator_id") == session["user_id"] or
            (event.get("coordinator_email") and event.get("coordinator_email").lower() == session.get("user_email", "").lower())
        )
        if not is_assigned:
            flash("Access Denied: You are not assigned to manage this event.", "danger")
            return redirect(url_for("coordinator_dashboard"))

    action = request.form.get("action", "draft")  # draft or publish
    winner = request.form.get("winner_name", "").strip()
    winner_usn = request.form.get("winner_usn", "").strip().upper()
    runner_up = request.form.get("runner_up_name", "").strip()
    runner_up_usn = request.form.get("runner_up_usn", "").strip().upper()
    third_place = request.form.get("third_place_name", "").strip()
    third_place_usn = request.form.get("third_place_usn", "").strip().upper()
    remarks = request.form.get("remarks", "").strip()
    send_email = request.form.get("send_email", "true") == "true"

    if action == "publish" and (not winner or not runner_up):
        flash("To publish official results, please provide at least 1st Place (Winner) and 2nd Place (Runner-up).", "warning")
        return redirect(url_for("coordinator_dashboard"))

    results_data = {
        "status": "published" if action == "publish" else "draft",
        "winner": winner,
        "winner_usn": winner_usn,
        "runner_up": runner_up,
        "runner_up_usn": runner_up_usn,
        "third_place": third_place,
        "third_place_usn": third_place_usn,
        "remarks": remarks,
        "last_updated_at": time.time(),
        "last_updated_by": session.get("user_name"),
        "last_updated_by_role": session.get("user_role")
    }

    update_fields = {"results": results_data}

    if action == "publish":
        results_data["published_at"] = time.time()
        results_data["published_by"] = session.get("user_name")
        update_fields["results_announced"] = True
        update_fields["event_status"] = "completed"
        update_fields["status"] = "completed"
        update_fields["completed_at"] = time.time()
        # Invalidate security key upon completion
        update_fields["security_key_hash"] = None
        update_fields["security_key_display"] = "EXPIRED"
    else:
        update_fields["results_announced"] = False

    events.update_one(
        {"_id": obj_id},
        {
            "$set": update_fields,
            "$push": {
                "activity_log": {
                    "action": f"results_{action}",
                    "by": session.get("user_name"),
                    "role": session.get("user_role"),
                    "timestamp": time.time(),
                    "details": f"Results saved as {action}"
                }
            }
        }
    )

    if action == "publish":
        notifications.insert_one({
            "event_id": str(event_id),
            "event_title": event.get("title", "Event"),
            "type": "result_announcement",
            "title": f"🏆 Results Announced: {event.get('title')}",
            "recipient_usns": sorted(TEST_NOTIFICATION_USNS),
            "message": f"Official results for '{event.get('title')}' have been published! 1st Place: {winner}" + (f" ({winner_usn})" if winner_usn else ""),
            "results": results_data,
            "created_at": time.time()
        })
        if send_email:
            send_bulk_result_notifications(event_id, event.get("title", "Campus Event"), results_data, event=event)
        flash(f"🏆 Results for '{event.get('title')}' published and event marked completed!", "success")
    else:
        flash(f"📝 Draft results for '{event.get('title')}' saved. Results remain private until published.", "info")

    return redirect(url_for("coordinator_dashboard"))


@app.route("/coordinator/events/<event_id>/announce-results", methods=["POST"])
def coordinator_announce_results(event_id):
    # Delegate to coordinator_save_results with publish action
    return coordinator_save_results(event_id)


@app.route("/coordinator/events/<event_id>/delete", methods=["POST"])
def coordinator_delete_event(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin"]:
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("coordinator_dashboard"))

    if check_and_update_event_completion(event):
        flash("⚠️ Cannot delete a completed event. Event records must be preserved.", "warning")
        return redirect(url_for("coordinator_dashboard"))

    events.delete_one({"_id": obj_id})
    event_registrations.delete_many({"event_id": str(event_id)})
    flash("Event removed successfully.", "info")
    return redirect(url_for("coordinator_dashboard"))


def _build_event_update_email_message(receiver_email, receiver_name, subject, title, action_label,
                                      date_str, time_str, venue, note, description):
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = MAIL_USERNAME
    message["To"] = receiver_email
    message.set_content(
        f"Hello {receiver_name},\n\n"
        f"The event '{title}' has been {action_label.lower()}.\n\n"
        f"Date: {date_str}\nTime: {time_str or 'TBD'}\nVenue: {venue}\n"
        f"{f'Note: {note}' if note else ''}\n\n"
        f"Please check your CampVerse Student Dashboard for the latest updates.\n\n"
        f"Regards,\nCampVerse Team\nGovernment Engineering College Mosalehosahalli"
    )

    safe_name = html_lib.escape(receiver_name)
    safe_title = html_lib.escape(title)
    safe_action = html_lib.escape(action_label)
    safe_date = html_lib.escape(date_str)
    safe_time = html_lib.escape(time_str or "TBD")
    safe_venue = html_lib.escape(venue)
    safe_note = html_lib.escape(note)
    safe_description = html_lib.escape(description).replace("\n", "<br>")
    action_color = "#ff8a9a" if action_label == "CANCELLED" else "#d58aff"
    note_html = (
        f'<div style="background: rgba(255, 77, 109, 0.12); border-left: 3px solid #ff4d6d; '
        f'border-radius: 8px; padding: 14px 16px; margin: 18px 0;">'
        f'<strong style="color: #ff9aae;">Update Note:</strong><br>{safe_note}</div>'
        if note else ""
    )

    html_content = f"""<!DOCTYPE html>
<html>
<body style="margin: 0; padding: 24px; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #090114; color: #ffffff;">
    <div style="max-width: 580px; margin: 0 auto; background: linear-gradient(145deg, #1b0a2e, #0c0418); border: 2px solid #b753ff; border-radius: 22px; overflow: hidden; box-shadow: 0 0 32px rgba(183, 83, 255, 0.4);">
        <div style="background: linear-gradient(135deg, #5a12a8, #28084d, #130326); padding: 30px 26px 22px; text-align: center; border-bottom: 1px solid rgba(190, 110, 255, 0.4);">
            <div style="font-size: 12px; letter-spacing: 3px; text-transform: uppercase; color: #6edff6; font-weight: bold; margin-bottom: 8px;">
                ✦ CAMPVERSE EVENT UPDATE ✦
            </div>
            <h1 style="margin: 0 0 10px; font-size: 28px; color: #ffffff; letter-spacing: 1.5px;">{safe_title}</h1>
            <span style="display: inline-block; background: rgba(255, 255, 255, 0.08); border: 1px solid {action_color}; color: {action_color}; padding: 7px 18px; border-radius: 20px; font-size: 13px; font-weight: bold;">
                {safe_action}
            </span>
        </div>
        <div style="padding: 26px;">
            <p style="font-size: 15px; color: #f0e6ff; line-height: 1.6; margin-top: 0;">
                Hello <strong style="color: #e5b3ff;">{safe_name}</strong>,<br>
                The event status has changed. Please review the latest details below.
            </p>
            <div style="background: rgba(140, 45, 230, 0.14); border: 1px solid rgba(190, 110, 255, 0.35); border-radius: 14px; padding: 18px; margin: 18px 0;">
                <table width="100%" cellpadding="6" cellspacing="0" style="font-size: 14px; color: #f1e6ff;">
                    <tr><td style="color: #ffd700; font-weight: bold; width: 42%;">📅 Date:</td><td>{safe_date}</td></tr>
                    <tr><td style="color: #ffd700; font-weight: bold;">⏰ Time:</td><td>{safe_time}</td></tr>
                    <tr><td style="color: #6edff6; font-weight: bold;">📍 Venue:</td><td>{safe_venue}</td></tr>
                    <tr><td style="color: #e5b3ff; font-weight: bold;">Status:</td><td style="color: {action_color}; font-weight: bold;">{safe_action}</td></tr>
                </table>
            </div>
            {note_html}
            <div style="background: rgba(255, 255, 255, 0.04); border-left: 3px solid #b753ff; border-radius: 8px; padding: 14px 16px;">
                <div style="font-size: 12px; text-transform: uppercase; letter-spacing: 1px; color: #d58aff; font-weight: bold; margin-bottom: 6px;">Event Details</div>
                <div style="font-size: 14px; color: #e2d2f0; line-height: 1.55;">{safe_description or 'No additional description.'}</div>
            </div>
            <div style="text-align: center; margin: 22px 0 8px;">
                <div style="display: inline-block; background: linear-gradient(135deg, #a838ff, #7011d0); border: 1px solid #d58aff; color: #ffffff; padding: 12px 28px; border-radius: 30px; font-size: 14px; font-weight: bold; letter-spacing: 1px;">
                    Log in to CampVerse Student Dashboard
                </div>
            </div>
        </div>
        <div style="background: rgba(0, 0, 0, 0.35); padding: 16px 24px; text-align: center; border-top: 1px solid rgba(190, 110, 255, 0.25);">
            <p style="margin: 0; font-size: 12px; color: #cbb4de;">CampVerse • Government Engineering College Mosalehosahalli</p>
            <p style="margin: 4px 0 0; font-size: 11px; color: #8e7a9e;">Uniting Campuses. Empowering Talent.</p>
        </div>
    </div>
</body>
</html>"""
    message.add_alternative(html_content, subtype="html")
    return message


def _dispatch_event_update_emails(regs, subject, title, action_label, date_str, time_str,
                                  venue, note, description, event=None):
    """Send event update emails only to the 4 configured test recipients during testing."""
    if not MAIL_USERNAME or not MAIL_PASSWORD:
        return

    def _worker():
        recipients = {}
        for r in (regs or []):
            if not _is_test_notification_recipient(r):
                continue
            em = (r.get("student_email") or "").strip().lower()
            if em and em not in recipients:
                recipients[em] = r.get("participant_name") or r.get("student_name") or "Student"

        if event is not None:
            for stu in users.find({"role": "student"}):
                if not _is_test_notification_recipient(stu):
                    continue
                em = (stu.get("email") or "").strip().lower()
                if not em or em in recipients:
                    continue
                if is_student_eligible_for_event(stu, event):
                    recipients[em] = stu.get("name") or "Student"

        if not recipients:
            return

        try:
            with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
                server.starttls()
                server.login(MAIL_USERNAME, MAIL_PASSWORD)
                for to_email, receiver_name in recipients.items():
                    try:
                        msg = _build_event_update_email_message(
                            to_email, receiver_name, subject, title, action_label,
                            date_str, time_str, venue, note, description
                        )
                        server.send_message(msg)
                    except Exception as e:
                        print(f"[EventUpdateMail] Failed to send to {to_email}: {e}")
        except Exception as e:
            print(f"[EventUpdateMail] SMTP connection failed: {e}")

    threading.Thread(target=_worker, daemon=True).start()


@app.route("/staff/events/<event_id>/modify", methods=["POST"])
def staff_modify_event(event_id):
    role = session.get("user_role")
    if "user_id" not in session or role not in ["dept_rep", "admin", "coordinator"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    redirect_target = {
        "dept_rep": "dept_rep_dashboard",
        "admin": "admin_dashboard",
        "coordinator": "coordinator_dashboard"
    }.get(role, "dashboard")

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for(redirect_target))

    if not _verify_event_staff_access(
        event,
        role,
        session["user_id"],
        session.get("user_email", "").lower(),
        session.get("user_department", "")
    ):
        flash("Unauthorized: You do not have permission to modify this event.", "danger")
        return redirect(url_for(redirect_target))

    if role == "coordinator" and str(event_id) not in (session.get("unlocked_events") or []):
        flash("Please verify the event security key first to modify this event.", "warning")
        return redirect(url_for("coordinator_dashboard"))

    if event.get("status") == "completed" or event.get("event_status") == "completed":
        flash("⚠️ Cannot modify a completed event.", "warning")
        return redirect(url_for(redirect_target))

    title = request.form.get("title", "").strip() or event.get("title", "")
    category = request.form.get("category", "").strip() or event.get("category", "Technical")
    date = request.form.get("date", "").strip() or event.get("date", "")
    time_val = request.form.get("time", "").strip()
    venue = request.form.get("venue", "").strip() or event.get("venue", "Campus Venue TBD")
    deadline = request.form.get("deadline", "").strip()
    description = request.form.get("description", "").strip() or event.get("description", "")
    event_action = request.form.get("event_action", "updated").strip().lower()
    if event_action not in ["updated", "rescheduled", "cancelled"]:
        flash("Invalid event update action.", "danger")
        return redirect(url_for(redirect_target))
    update_note = request.form.get("update_note", "").strip()

    if request.form.get("no_seat_limit"):
        max_seats = None
    elif "max_seats" in request.form:
        max_seats = parse_max_seats(request.form, default=event.get("max_seats", 100) or 100)
    else:
        max_seats = event.get("max_seats")

    # Optional coordinator reassignment / edit
    new_coord_name = request.form.get("coordinator_name", "").strip()
    new_coord_email = request.form.get("coordinator_email", "").strip().lower()
    coord_update = {}
    if new_coord_name and new_coord_email and re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", new_coord_email):
        coord_user = users.find_one({"email": new_coord_email, "role": "coordinator"})
        if not coord_user:
            passcode = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
            users.insert_one({
                "name": new_coord_name,
                "email": new_coord_email,
                "role": "coordinator",
                "department": event.get("organizing_department", "CSE"),
                "password_hash": generate_password_hash(passcode),
                "email_verified": True,
                "created_at": time.time()
            })
            coord_user = users.find_one({"email": new_coord_email})
        coord_update = {
            "assigned_coordinator_id": str(coord_user["_id"]) if coord_user else event.get("assigned_coordinator_id", ""),
            "coordinator_id": str(coord_user["_id"]) if coord_user else event.get("coordinator_id", ""),
            "coordinator_name": new_coord_name,
            "coordinator_email": new_coord_email,
        }
        if new_coord_email != (event.get("coordinator_email") or "").lower():
            new_raw_key = generate_event_security_key()
            coord_update["security_key_hash"] = hash_security_key(new_raw_key)
            coord_update["security_key_raw"] = new_raw_key
            coord_update["security_key_display"] = new_raw_key[:4] + "****" + new_raw_key[-4:]
            send_event_security_key_email(new_coord_email, new_coord_name, title, str(event_id), new_raw_key)

    # Optional custom fields update
    custom_fields_update = {}
    if "custom_label[]" in request.form:
        custom_fields_update["custom_fields"] = _extract_custom_fields(request.form)

    if event_action == "cancelled":
        new_status = "cancelled"
        new_event_status = "cancelled"
        action_label = "CANCELLED"
    elif event_action == "rescheduled":
        new_status = "approved" if event.get("status") in ["approved", "cancelled"] else event.get("status", "pending")
        new_event_status = "rescheduled"
        action_label = "RESCHEDULED"
    else:
        new_status = "approved" if event.get("status") in ["approved", "cancelled"] else event.get("status", "pending")
        new_event_status = "upcoming" if event.get("event_status") == "cancelled" else event.get("event_status", "upcoming")
        action_label = "UPDATED"

    events.update_one(
        {"_id": obj_id},
        {
            "$set": {
                "title": title,
                "category": category,
                "date": date,
                "time": time_val,
                "venue": venue,
                "deadline": deadline,
                "max_seats": max_seats,
                "description": description,
                "status": new_status,
                "event_status": new_event_status,
                "update_note": update_note,
                "edited_at": time.time(),
                "edited_by": session.get("user_name"),
                **coord_update,
                **custom_fields_update
            },
            "$push": {
                "activity_log": {
                    "action": f"event_{event_action}",
                    "by": session.get("user_name"),
                    "role": role,
                    "timestamp": time.time(),
                    "details": update_note or f"Event marked as {action_label}"
                }
            }
        }
    )

    # Sync all student registrations for this event so their dashboard updates immediately
    event_registrations.update_many(
        {"$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]},
        {"$set": {
            "event_title": title,
            "event_date": date,
            "event_venue": venue,
            "event_status": new_event_status,
            "event_update_note": update_note
        }}
    )

    # Build notification message for students
    note_suffix = f" Note: {update_note}" if update_note else ""
    if event_action == "cancelled":
        notif_msg = f"🚫 Event '{title}' has been CANCELLED.{note_suffix}"
    elif event_action == "rescheduled":
        notif_msg = f"🔄 Event '{title}' has been RESCHEDULED to {date} ({time_val or 'TBD'}) at {venue}.{note_suffix}"
    else:
        notif_msg = f"📢 Event '{title}' details updated ({date} at {venue}).{note_suffix}"

    notifications.insert_one({
        "type": "event_update",
        "event_id": str(event_id),
        "event_title": title,
        "recipient_usns": sorted(TEST_NOTIFICATION_USNS),
        "action": event_action,
        "message": notif_msg,
        "created_at": time.time()
    })

    # Send the themed update email to all eligible students (respected branch / entire college) and registered participants.
    regs = list(event_registrations.find({"$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]}))
    email_subject = f"CampVerse Update: {title} ({action_label})"
    _dispatch_event_update_emails(
        regs,
        email_subject,
        title,
        action_label,
        date,
        time_val,
        venue,
        update_note,
        description,
        event=event
    )

    flash(f"✅ Event '{title}' {action_label.lower()}! Eligible students have been notified by email.", "success")
    return redirect(url_for(redirect_target))


@app.route("/coordinator/events/<event_id>/edit", methods=["POST"])
def coordinator_edit_event(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin"]:
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("coordinator_dashboard"))

    if check_and_update_event_completion(event):
        flash("⚠️ Cannot edit a completed event. Completed events are read-only.", "warning")
        return redirect(url_for("coordinator_dashboard"))

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "General").strip()
    date = request.form.get("date", "").strip()
    time_val = request.form.get("time", "").strip()
    venue = request.form.get("venue", "").strip()
    deadline = request.form.get("deadline", "").strip()
    max_seats = parse_max_seats(request.form)
    contact = request.form.get("coordinator_contact", "").strip()
    description = request.form.get("description", "").strip()

    if not title or not date or not description:
        flash("Please fill all required fields.", "warning")
        return redirect(url_for("coordinator_dashboard"))

    custom_fields = _extract_custom_fields(request.form)

    events.update_one(
        {"_id": obj_id},
        {"$set": {
            "title": title, "category": category, "date": date,
            "time": time_val, "venue": venue or "Campus Venue TBD", "deadline": deadline,
            "max_seats": max_seats, "coordinator_contact": contact,
            "description": description,
            "custom_fields": custom_fields,
            "status": "pending",
            "edited_at": time.time()
        },
        "$push": {
            "activity_log": {
                "action": "event_edited",
                "by": session.get("user_name"),
                "role": session.get("user_role"),
                "timestamp": time.time()
            }
        }}
    )

    # Send updated notification to registered students
    regs = list(event_registrations.find({"$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]}))
    notif_msg = f"📢 Event '{title}' details have been modified by the coordinator and re-submitted for admin approval."
    notifications.insert_one({
        "type": "event_update",
        "event_id": str(event_id),
        "event_title": title,
        "recipient_usns": sorted(TEST_NOTIFICATION_USNS),
        "action": "updated",
        "message": notif_msg,
        "created_at": time.time()
    })
    email_subject = f"CampVerse Update: {title} (MODIFIED)"
    _dispatch_event_update_emails(
        regs,
        email_subject,
        title,
        "UPDATED",
        date,
        time_val,
        venue,
        "",
        description,
        event=event
    )

    flash(f"Event '{title}' updated and re-submitted for admin approval.", "success")
    return redirect(url_for("coordinator_dashboard"))


# Change Secret Passcode for Coordinator
@app.route("/coordinator/change-secret-code", methods=["POST"])
def coordinator_change_secret_code():
    if "user_id" not in session or session.get("user_role") != "coordinator":
        flash("Unauthorized access.", "danger")
        return redirect(url_for("staff_login"))

    current_code = request.form.get("current_code", "").strip()
    new_code = request.form.get("new_code", "").strip()
    confirm_code = request.form.get("confirm_code", "").strip()

    actual_current = get_staff_secret_code("coordinator")

    if not current_code or not hmac.compare_digest(current_code, actual_current):
        flash("⚠️ Current coordinator secret access code is incorrect.", "danger")
        return redirect(url_for("coordinator_dashboard"))

    if len(new_code) < 6:
        flash("⚠️ New secret passcode must be at least 6 characters long.", "danger")
        return redirect(url_for("coordinator_dashboard"))

    if new_code != confirm_code:
        flash("⚠️ New passcode and confirmation passcode do not match.", "danger")
        return redirect(url_for("coordinator_dashboard"))

    set_staff_secret_code("coordinator", new_code)
    flash("🎉 Coordinator secret passcode changed successfully! Remember this passcode for your next login.", "success")
    return redirect(url_for("coordinator_dashboard"))


# Change Secret Passcode for Administrator
@app.route("/admin/change-secret-code", methods=["POST"])
def admin_change_secret_code():
    if "user_id" not in session or session.get("user_role") != "admin":
        flash("Unauthorized access.", "danger")
        return redirect(url_for("staff_login"))

    current_code = request.form.get("current_code", "").strip()
    new_code = request.form.get("new_code", "").strip()
    confirm_code = request.form.get("confirm_code", "").strip()

    actual_current = get_staff_secret_code("admin")

    if not current_code or not hmac.compare_digest(current_code, actual_current):
        flash("⚠️ Current administrator secret access code is incorrect.", "danger")
        return redirect(url_for("admin_dashboard"))

    if len(new_code) < 6:
        flash("⚠️ New secret passcode must be at least 6 characters long.", "danger")
        return redirect(url_for("admin_dashboard"))

    if new_code != confirm_code:
        flash("⚠️ New passcode and confirmation passcode do not match.", "danger")
        return redirect(url_for("admin_dashboard"))

    set_staff_secret_code("admin", new_code)
    flash("🎉 Administrator secret passcode changed successfully! Remember this passcode for your next login.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/coordinator/events/<event_id>/registrations")
def coordinator_event_registrations(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin", "dept_rep"]:
        flash("Please log in as Coordinator, Department Representative, or Administrator to view registrations.", "warning")
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
    except Exception:
        flash("Invalid event ID.", "danger")
        return redirect(url_for("dashboard"))

    event = events.find_one({"_id": obj_id})
    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("dashboard"))

    # Find all student registrations for this event
    regs = list(event_registrations.find({"$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]}).sort("registered_at", -1))

    # Auto-resolve USN if missing from older registrations
    for r in regs:
        if not r.get("participant_usn") and r.get("student_id"):
            try:
                stu = users.find_one({"_id": ObjectId(r["student_id"])})
                if stu and stu.get("usn"):
                    r["participant_usn"] = stu["usn"]
            except Exception:
                pass

    return render_template("event_registrations.html", event=event, registrations=regs)


# =========================================================
# JUDGE ASSIGNMENT & MARKS (Coordinator & Dept Rep)
# Judge name only; secret key generated per event.
# Marks page: Judge 1 / Judge 2 / Judge 3 (optional) + Total.
# Totals shown to Dept Rep only. Announce option publishes results.
# =========================================================

def _verify_event_staff_access(event, role, user_id, user_email, user_department):
    """Return True if the logged-in staff can manage this event."""
    if role == "admin":
        return True
    if role == "dept_rep":
        return (event.get("organizing_department", "").upper() == (user_department or "").upper())
    if role == "coordinator":
        u_email = (user_email or "").lower()
        assigned_list = event.get("assigned_coordinators") or []
        in_assigned_list = any(
            (ac.get("id") == user_id) or ((ac.get("email") or "").lower() == u_email)
            for ac in assigned_list
        )
        return (
            event.get("assigned_coordinator_id") == user_id or
            event.get("coordinator_id") == user_id or
            (event.get("coordinator_email") and event.get("coordinator_email").lower() == u_email) or
            in_assigned_list
        )
    return False


@app.route("/staff/events/<event_id>/judges")
def staff_manage_judges(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    role = session.get("user_role")
    try:
        event = events.find_one({"_id": ObjectId(event_id)})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("staff_login"))

    if not _verify_event_staff_access(
        event,
        role,
        session["user_id"],
        session.get("user_email", "").lower(),
        session.get("user_department", "")
    ):
        flash("Access Denied.", "danger")
        return redirect(url_for("staff_login"))

    judge_names = list(event.get("judge_names") or [])
    while len(judge_names) < 2:
        judge_names.append("")

    return render_template(
        "judge_management.html",
        event=event,
        judge_names=judge_names,
        judge_secret_key=event.get("judge_secret_key_raw", ""),
        judging_criteria=event.get("judging_criteria") or []
    )


@app.route("/staff/events/<event_id>/assign-judges", methods=["POST"])
def staff_assign_judges(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    role = session.get("user_role")
    user_id = session["user_id"]
    user_email = session.get("user_email", "").lower()
    user_department = session.get("user_department", "")

    redirect_target = {
        "dept_rep": "dept_rep_dashboard",
        "admin": "admin_dashboard",
        "coordinator": "coordinator_dashboard"
    }.get(role, "dashboard")

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for(redirect_target))

    if not _verify_event_staff_access(event, role, user_id, user_email, user_department):
        flash("Access Denied: You can only assign judges to events in your department / assigned to you.", "danger")
        return redirect(url_for(redirect_target))

    judge_names = [n.strip() for n in request.form.getlist("judge_name[]") if n.strip()]
    if not judge_names:
        flash("Please enter at least one judge name.", "warning")
        return redirect(url_for("staff_manage_judges", event_id=event_id))

    custom_key = request.form.get("judge_secret_key", "").strip().upper()
    if custom_key:
        raw_key = custom_key
        key_hash = hash_security_key(raw_key)
    else:
        raw_key = event.get("judge_secret_key_raw")
        key_hash = event.get("judge_secret_key_hash")
        if not raw_key or not key_hash:
            raw_key = generate_event_security_key()
            key_hash = hash_security_key(raw_key)

    # Extract judging criteria from the same unified form
    c_names = request.form.getlist("criteria_name[]")
    c_max_list = request.form.getlist("criteria_max_marks[]")
    criteria = []
    for idx, cname in enumerate(c_names):
        cname = (cname or "").strip()
        if not cname:
            continue
        raw_max = c_max_list[idx] if idx < len(c_max_list) else "10"
        try:
            max_m = float(raw_max)
            if max_m <= 0:
                max_m = 10.0
        except (ValueError, TypeError):
            max_m = 10.0
        criteria.append({"name": cname, "max_marks": max_m})

    update = {
        "judge_names": judge_names,
        "judging_criteria": criteria,
        "judge_secret_key_raw": raw_key,
        "judge_secret_key_hash": key_hash,
        "judge_key_generated_at": time.time(),
        "judge_key_generated_by": session.get("user_name"),
    }

    events.update_one(
        {"_id": obj_id},
        {
            "$set": update,
            "$push": {
                "activity_log": {
                    "action": "judges_assigned",
                    "by": session.get("user_name"),
                    "role": role,
                    "timestamp": time.time(),
                    "details": f"Assigned judges: {', '.join(judge_names)} ({len(criteria)} criteria)"
                }
            }
        }
    )

    flash(f"✅ Judges ({', '.join(judge_names)}) and {len(criteria)} judging criteria saved! Super Key: {raw_key}", "success")
    return redirect(url_for(redirect_target))


@app.route("/staff/events/<event_id>/judge-key", methods=["POST"])
def staff_regenerate_judge_key(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    role = session.get("user_role")
    user_id = session["user_id"]
    user_email = session.get("user_email", "").lower()
    user_department = session.get("user_department", "")

    redirect_target = {
        "dept_rep": "dept_rep_dashboard",
        "admin": "admin_dashboard",
        "coordinator": "coordinator_dashboard"
    }.get(role, "dashboard")

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for(redirect_target))

    if not _verify_event_staff_access(event, role, user_id, user_email, user_department):
        flash("Access Denied.", "danger")
        return redirect(url_for(redirect_target))

    raw_key = generate_event_security_key()
    key_hash = hash_security_key(raw_key)

    events.update_one(
        {"_id": obj_id},
        {
            "$set": {
                "judge_secret_key_raw": raw_key,
                "judge_secret_key_hash": key_hash,
                "judge_key_regenerated_at": time.time(),
                "judge_key_regenerated_by": session.get("user_name"),
            },
            "$push": {
                "activity_log": {
                    "action": "judge_key_regenerated",
                    "by": session.get("user_name"),
                    "role": role,
                    "timestamp": time.time(),
                    "details": "Judge secret key regenerated"
                }
            }
        }
    )

    flash("🔑 Judge Secret Key regenerated. Previous key invalidated.", "success")
    return redirect(url_for("staff_manage_judges", event_id=event_id))


@app.route("/staff/events/<event_id>/judging-criteria", methods=["POST"])
def staff_save_judging_criteria(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "dept_rep", "admin"]:
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    role = session.get("user_role")
    user_id = session["user_id"]
    user_email = session.get("user_email", "").lower()
    user_department = session.get("user_department", "")

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("staff_login"))

    if not _verify_event_staff_access(event, role, user_id, user_email, user_department):
        flash("Access Denied.", "danger")
        return redirect(url_for("staff_login"))

    names = request.form.getlist("criteria_name[]")
    max_marks_list = request.form.getlist("criteria_max_marks[]")
    criteria = []
    for idx, cname in enumerate(names):
        cname = (cname or "").strip()
        if not cname:
            continue
        raw_max = max_marks_list[idx] if idx < len(max_marks_list) else "10"
        try:
            max_m = float(raw_max)
            if max_m <= 0:
                max_m = 10.0
        except (ValueError, TypeError):
            max_m = 10.0
        criteria.append({"name": cname, "max_marks": max_m})

    events.update_one(
        {"_id": obj_id},
        {
            "$set": {"judging_criteria": criteria},
            "$push": {
                "activity_log": {
                    "action": "judging_criteria_updated",
                    "by": session.get("user_name"),
                    "role": role,
                    "timestamp": time.time(),
                    "details": f"Updated {len(criteria)} judging criteria"
                }
            }
        }
    )

    flash(f"📋 Saved {len(criteria)} judging criteria for '{event.get('title')}'.", "success")
    return redirect(url_for("staff_manage_judges", event_id=event_id))


@app.route("/judge/events/<event_id>/verify-key", methods=["POST"])
def judge_verify_security_key(event_id):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "dept_rep", "admin"]:
        return jsonify({"success": False, "message": "Unauthorized."}), 403

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        return jsonify({"success": False, "message": "Invalid event ID."}), 400

    if not event:
        return jsonify({"success": False, "message": "Event not found."}), 404

    entered_key = request.form.get("security_key", "").strip().upper()
    if not entered_key:
        return jsonify({"success": False, "message": "Enter the Judge Secret Key."}), 400

    actual_hash = event.get("judge_secret_key_hash")
    if not actual_hash or not hmac.compare_digest(hash_security_key(entered_key), actual_hash):
        return jsonify({"success": False, "message": "Invalid Judge Secret Key."}), 401

    if "unlocked_judge_events" not in session or not isinstance(session["unlocked_judge_events"], list):
        session["unlocked_judge_events"] = []

    if str(event_id) not in session["unlocked_judge_events"]:
        session["unlocked_judge_events"].append(str(event_id))
        session.modified = True

    return jsonify({"success": True, "message": "Judge key verified. Marks entry unlocked."})


@app.route("/judge/events/<event_id>/marks")
def judge_enter_marks(event_id):
    role = session.get("user_role")
    if "user_id" not in session or role not in ["judge", "coordinator", "dept_rep", "admin"]:
        flash("Please sign in with the Judge Secret Key to enter marks.", "warning")
        return redirect(url_for("staff_login"))

    if str(event_id) not in (session.get("unlocked_judge_events") or []):
        flash("Please verify the Judge Secret Key first.", "warning")
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("staff_login"))

    judge_names = [j.strip() for j in (event.get("judge_names") or []) if j and j.strip()]
    if not judge_names:
        judge_names = ["Judge 1"]

    if role == "judge":
        active_judge = session.get("judge_name") or judge_names[0]
        if active_judge not in judge_names:
            active_judge = judge_names[0]
    else:
        requested_judge = request.args.get("judge", "").strip()
        active_judge = requested_judge if requested_judge in judge_names else judge_names[0]

    judging_criteria = event.get("judging_criteria") or []

    registrations = list(event_registrations.find({
        "$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]
    }).sort("registered_at", 1))

    regs = []
    seen_usns = set()
    for registration in registrations:
        t_name = (registration.get("team_name") or "").strip()
        lead_label = f"Team: {t_name}" if t_name else ("Team / Lead" if registration.get("team_members") else "Solo")
        member_label = f"Team: {t_name}" if t_name else f"Team ({registration.get('participant_name') or registration.get('student_name') or 'Lead'})"
        participants = [{
            "participant_name": registration.get("participant_name") or registration.get("student_name") or "Participant",
            "participant_usn": registration.get("participant_usn") or registration.get("student_usn") or "",
            "team_label": lead_label,
        }]
        for member in (registration.get("team_members") or []):
            participants.append({
                "participant_name": member.get("name", "Participant"),
                "participant_usn": member.get("usn", ""),
                "team_label": member_label,
            })

        for participant in participants:
            usn = (participant.get("participant_usn") or "").strip().upper()
            if not usn and registration.get("student_id"):
                try:
                    stu = users.find_one({"_id": ObjectId(registration["student_id"])})
                    if stu and stu.get("usn"):
                        usn = stu["usn"].strip().upper()
                except Exception:
                    pass

            if not usn or usn in seen_usns:
                continue

            seen_usns.add(usn)
            regs.append({
                "participant_name": participant.get("participant_name") or "Participant",
                "participant_usn": usn,
                "team_label": participant.get("team_label", ""),
            })

    existing = judge_marks.find_one({"event_id": str(event_id)}) or {}
    judge_submissions = existing.get("judge_submissions") or {}
    active_entry = judge_submissions.get(active_judge) or {}
    active_sub = active_entry.get("scores") or {}
    is_submitted = bool(active_entry.get("locked") or (active_judge in judge_submissions))

    marks_by_usn = {}
    for p in (existing.get("participants") or []):
        marks_by_usn[p["usn"]] = p

    return render_template(
        "judge_marks.html",
        event=event,
        judge_names=judge_names,
        active_judge=active_judge,
        is_judge_role=(role == "judge"),
        is_submitted=is_submitted,
        judging_criteria=judging_criteria,
        registrations=regs,
        active_scores=active_sub,
        marks_by_usn=marks_by_usn,
        judge_submissions=judge_submissions,
    )


@app.route("/judge/events/<event_id>/marks/save", methods=["POST"])
def judge_save_marks(event_id):
    role = session.get("user_role")
    if "user_id" not in session or role not in ["judge", "coordinator", "dept_rep", "admin"]:
        flash("Unauthorized access.", "danger")
        return redirect(url_for("staff_login"))

    if str(event_id) not in (session.get("unlocked_judge_events") or []):
        flash("Please verify the Judge Secret Key first.", "warning")
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("staff_login"))

    judge_names = [j.strip() for j in (event.get("judge_names") or []) if j and j.strip()]
    if not judge_names:
        judge_names = ["Judge 1"]

    if role == "judge":
        active_judge = session.get("judge_name") or judge_names[0]
    else:
        requested = request.form.get("active_judge", "").strip()
        active_judge = requested if requested in judge_names else judge_names[0]

    judging_criteria = event.get("judging_criteria") or []

    participant_usns = request.form.getlist("participant_usn[]")
    participant_names = request.form.getlist("participant_name[]")

    def _to_float(v):
        try:
            return float(v) if v != "" else None
        except (ValueError, TypeError):
            return None

    existing = judge_marks.find_one({"event_id": str(event_id)}) or {}
    judge_submissions = dict(existing.get("judge_submissions") or {})

    if role == "judge" and active_judge in judge_submissions and judge_submissions[active_judge].get("locked", True):
        flash("⚠️ Your marks have already been submitted and cannot be modified.", "warning")
        return redirect(url_for("judge_enter_marks", event_id=event_id))

    current_judge_scores = {}
    saved_count = 0
    for idx, usn in enumerate(participant_usns):
        usn = (usn or "").strip().upper()
        name = (participant_names[idx] if idx < len(participant_names) else "").strip() or "Participant"
        if not usn:
            continue

        if judging_criteria:
            crit_scores = {}
            vals = []
            for c_idx, crit in enumerate(judging_criteria):
                raw_val = request.form.get(f"crit_{c_idx}_{usn}", "").strip()
                val = _to_float(raw_val)
                if val is not None:
                    max_m = float(crit.get("max_marks", 100))
                    if val < 0 or val > max_m:
                        flash(f"❌ Invalid mark for {name} in '{crit['name']}': must be between 0 and {max_m}.", "danger")
                        return redirect(url_for("judge_enter_marks", event_id=event_id, judge=active_judge))
                    crit_scores[crit["name"]] = round(val, 2)
                    vals.append(val)
            j_total = round(sum(vals), 2) if vals else None
            current_judge_scores[usn] = {
                "name": name,
                "criteria": crit_scores,
                "judge_total": j_total,
            }
        else:
            raw_val = request.form.get(f"overall_{usn}", "").strip()
            val = _to_float(raw_val)
            if val is not None and val < 0:
                flash(f"❌ Invalid mark for {name}: cannot be negative.", "danger")
                return redirect(url_for("judge_enter_marks", event_id=event_id, judge=active_judge))
            j_total = round(val, 2) if val is not None else None
            current_judge_scores[usn] = {
                "name": name,
                "criteria": {"Overall": j_total} if j_total is not None else {},
                "judge_total": j_total,
            }

        if current_judge_scores[usn]["judge_total"] is not None:
            saved_count += 1

    judge_submissions[active_judge] = {
        "submitted_at": time.time(),
        "submitted_by": session.get("user_name"),
        "locked": True,
        "scores": current_judge_scores,
    }

    # Recompute aggregated participant totals across all judges
    participants = []
    for idx, usn in enumerate(participant_usns):
        usn = (usn or "").strip().upper()
        name = (participant_names[idx] if idx < len(participant_names) else "").strip() or "Participant"
        if not usn:
            continue

        judge_scores_map = {}
        all_vals = []
        for jname in judge_names:
            j_entry = ((judge_submissions.get(jname) or {}).get("scores") or {}).get(usn) or {}
            jt = j_entry.get("judge_total")
            if jt is not None:
                judge_scores_map[jname] = jt
                all_vals.append(jt)

        grand_total = round(sum(all_vals), 2) if all_vals else None
        participants.append({
            "usn": usn,
            "name": name,
            "judge_scores": judge_scores_map,
            "total": grand_total,
        })

    judge_marks.update_one(
        {"event_id": str(event_id)},
        {
            "$set": {
                "event_id": str(event_id),
                "event_title": event.get("title", ""),
                "judge_submissions": judge_submissions,
                "participants": participants,
                "saved_by": session.get("user_name"),
                "saved_at": time.time(),
            }
        },
        upsert=True
    )

    # Delete judge secret key once all assigned judges have submitted their marks
    if all(j in judge_submissions for j in judge_names):
        events.update_one(
            {"_id": obj_id},
            {"$unset": {"judge_secret_key_raw": "", "judge_secret_key_hash": ""}}
        )

    flash(f"📝 Marks submitted and locked by {active_judge} for {saved_count} participant(s) in '{event.get('title')}'.", "success")
    return redirect(url_for("judge_enter_marks", event_id=event_id, judge=active_judge))


@app.route("/staff/events/<event_id>/judge-results")
def staff_judge_results(event_id):
    role = session.get("user_role")
    if "user_id" not in session or role not in ["dept_rep", "coordinator", "admin"]:
        flash("Only Department Representatives and assigned Coordinators can view judge results.", "warning")
        return redirect(url_for("staff_login"))

    user_department = session.get("user_department", "")
    user_id = session["user_id"]
    user_email = session.get("user_email", "").lower()

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("dept_rep_dashboard" if role == "dept_rep" else "coordinator_dashboard"))

    if not _verify_event_staff_access(event, role, user_id, user_email, user_department):
        flash("Access Denied: You do not have permission to view results for this event.", "danger")
        return redirect(url_for("dept_rep_dashboard" if role == "dept_rep" else "coordinator_dashboard"))

    existing = judge_marks.find_one({"event_id": str(event_id)}) or {}
    participants = existing.get("participants", [])
    scored_participants = [p for p in participants if p.get("total") is not None]
    ranked_participants = sorted(scored_participants, key=lambda p: float(p.get("total") or 0), reverse=True)

    judge_names = [j.strip() for j in (event.get("judge_names") or []) if j and j.strip()]
    judge_submissions = existing.get("judge_submissions") or {}

    return render_template(
        "judge_results.html",
        event=event,
        participants=ranked_participants,
        judge_names=judge_names,
        judge_submissions=judge_submissions,
    )


@app.route("/staff/events/<event_id>/announce-results", methods=["POST"])
def staff_announce_results(event_id):
    if "user_id" not in session or session.get("user_role") != "dept_rep":
        flash("Only Department Representatives can announce and publish results.", "danger")
        return redirect(url_for("staff_login"))

    role = session.get("user_role")
    user_id = session["user_id"]
    user_email = session.get("user_email", "").lower()
    user_department = session.get("user_department", "")

    redirect_target = "dept_rep_dashboard"

    try:
        obj_id = ObjectId(event_id)
        event = events.find_one({"_id": obj_id})
    except Exception:
        event = None

    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for(redirect_target))

    if not _verify_event_staff_access(event, role, user_id, user_email, user_department):
        flash("Access Denied.", "danger")
        return redirect(url_for(redirect_target))

    existing = judge_marks.find_one({"event_id": str(event_id)})
    participants = existing.get("participants", []) if existing else []
    scored_participants = [p for p in participants if p.get("total") is not None]
    if not scored_participants:
        flash("Save at least one participant score before announcing results.", "warning")
        return redirect(url_for(redirect_target))

    # Build results summary
    ranked = sorted(
        scored_participants,
        key=lambda p: p["total"],
        reverse=True
    )

    results_data = {
        "status": "published",
        "winner": ranked[0]["name"] if len(ranked) >= 1 else "",
        "winner_usn": ranked[0]["usn"] if len(ranked) >= 1 else "",
        "winner_total": ranked[0]["total"] if len(ranked) >= 1 else None,
        "runner_up": ranked[1]["name"] if len(ranked) >= 2 else "",
        "runner_up_usn": ranked[1]["usn"] if len(ranked) >= 2 else "",
        "runner_up_total": ranked[1]["total"] if len(ranked) >= 2 else None,
        "third_place": ranked[2]["name"] if len(ranked) >= 3 else "",
        "third_place_usn": ranked[2]["usn"] if len(ranked) >= 3 else "",
        "third_place_total": ranked[2]["total"] if len(ranked) >= 3 else None,
        "participants": participants,
        "published_at": time.time(),
        "published_by": session.get("user_name"),
    }

    events.update_one(
        {"_id": obj_id},
        {
            "$set": {
                "results": results_data,
                "results_announced": True,
                "status": "completed",
                "event_status": "completed",
                "completed_at": time.time(),
            },
            "$push": {
                "activity_log": {
                    "action": "results_announced",
                    "by": session.get("user_name"),
                    "role": role,
                    "timestamp": time.time(),
                    "details": "Results announced from judge marks"
                }
            }
        }
    )

    notifications.insert_one({
        "event_id": str(event_id),
        "event_title": event.get("title", "Event"),
        "type": "result_announcement",
        "title": f"🏆 Results Announced: {event.get('title')}",
        "recipient_usns": sorted(TEST_NOTIFICATION_USNS),
        "message": f"Official results for '{event.get('title')}' have been published!",
        "results": results_data,
        "created_at": time.time()
    })
    send_bulk_result_notifications(event_id, event.get("title", "Campus Event"), results_data, event=event)

    flash("🏆 Results announced and published from judge marks!", "success")
    return redirect(url_for(redirect_target))


# =========================================================
@app.route("/staff/events/<event_id>/registrations/<reg_id>/modify", methods=["POST"])
def staff_modify_registration(event_id, reg_id):
    if "user_id" not in session or session.get("user_role") not in ["admin", "dept_rep"]:
        flash("Only Administrators and Department Representatives can modify student registration details.", "danger")
        return redirect(url_for("staff_login"))

    try:
        event = events.find_one({"_id": ObjectId(event_id)})
        reg = event_registrations.find_one({"_id": ObjectId(reg_id)})
    except Exception:
        event = None
        reg = None

    if not event or not reg:
        flash("Event or registration record not found.", "danger")
        return redirect(url_for("dashboard"))

    if event.get("status") == "completed" or event.get("event_status") == "completed":
        flash("⚠️ Cannot modify registrations for a completed event.", "warning")
        return redirect(url_for("coordinator_event_registrations", event_id=event_id))

    reg_name = request.form.get("reg_name", "").strip()
    reg_usn = request.form.get("reg_usn", "").strip().upper()
    reg_phone = request.form.get("reg_phone", "").strip()
    reg_email = request.form.get("reg_email", "").strip().lower()

    try:
        num_participants = int(request.form.get("num_participants", reg.get("num_participants", 1)) or 1)
    except (ValueError, TypeError):
        num_participants = int(reg.get("num_participants", 1) or 1)

    team_names = request.form.getlist("team_name[]")
    team_usns = request.form.getlist("team_usn[]")
    team_members, err_msg = _validate_and_collect_registration(
        event, reg_name, reg_usn, num_participants, team_names, team_usns, exclude_reg_id=reg["_id"]
    )
    if err_msg:
        flash(err_msg, "danger")
        return redirect(url_for("coordinator_event_registrations", event_id=event_id))

    update_fields = {
        "participant_name": reg_name,
        "participant_usn": reg_usn,
        "student_phone": reg_phone,
        "num_participants": num_participants,
        "team_members": team_members,
        "updated_at": time.time(),
        "updated_by": session.get("user_role")
    }
    if reg_email:
        update_fields["student_email"] = reg_email

    event_registrations.update_one({"_id": reg["_id"]}, {"$set": update_fields})
    flash(f"✏️ Registration details updated for {reg_name} ({reg_usn}).", "success")
    return redirect(url_for("coordinator_event_registrations", event_id=event_id))


@app.route("/coordinator/events/<event_id>/download/<fmt>")
def coordinator_download_registrations(event_id, fmt):
    if "user_id" not in session or session.get("user_role") not in ["coordinator", "admin", "dept_rep"]:
        flash("Please log in as Coordinator, Department Representative, or Administrator to download registrations.", "warning")
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
    except Exception:
        flash("Invalid event ID.", "danger")
        return redirect(url_for("dashboard"))

    event = events.find_one({"_id": obj_id})
    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("dashboard"))

    regs = list(event_registrations.find({"$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]}).sort("registered_at", -1))

    rows = []
    for i, r in enumerate(regs, 1):
        usn_val = r.get("participant_usn") or r.get("student_usn")
        if not usn_val and r.get("student_id"):
            try:
                stu = users.find_one({"_id": ObjectId(r["student_id"])})
                if stu and stu.get("usn"):
                    usn_val = stu["usn"]
            except Exception:
                pass

        reg_time_str = ""
        if r.get("registered_at"):
            try:
                reg_time_str = datetime.fromtimestamp(float(r["registered_at"])).strftime("%Y-%m-%d %I:%M %p")
            except Exception:
                reg_time_str = str(r["registered_at"])

        team = r.get("team_members", [])
        team_str = ", ".join([f"{m.get('name')} ({m.get('usn')})" for m in team]) if team else "Single Participant"

        rows.append({
            "S.No": i,
            "Participant Name": r.get("participant_name") or r.get("student_name", "—"),
            "USN": usn_val or "—",
            "Phone": r.get("student_phone", "—"),
            "Email": r.get("student_email", "—"),
            "No. of Participants": r.get("num_participants", 1),
            "Team Members": team_str,
            "Registered At": reg_time_str
        })

    from flask import Response

    clean_title = re.sub(r'[^a-zA-Z0-9_-]', '_', event.get('title', 'event'))

    if fmt == "json":
        output = json.dumps(rows, indent=2)
        return Response(
            output,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{clean_title}_registrations.json"'}
        )
    elif fmt in ["excel", "csv"]:
        import io
        import csv
        si = io.StringIO()
        # Add UTF-8 BOM so Microsoft Excel renders characters cleanly
        si.write('\ufeff')
        fieldnames = ["S.No", "Participant Name", "USN", "Phone", "Email", "No. of Participants", "Team Members", "Registered At"]
        writer = csv.DictWriter(si, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        output = si.getvalue()
        return Response(
            output,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{clean_title}_registrations.csv"'}
        )
    else:
        flash("Invalid download format requested.", "danger")
        return redirect(url_for("coordinator_event_registrations", event_id=event_id))


@app.route("/events/<event_id>/report")
def generate_event_report(event_id):
    role = session.get("user_role")
    if "user_id" not in session or role not in ["admin", "dept_rep", "coordinator"]:
        flash("Please log in as Staff to generate reports.", "warning")
        return redirect(url_for("staff_login"))

    try:
        obj_id = ObjectId(event_id)
    except Exception:
        flash("Invalid event ID.", "danger")
        return redirect(url_for("dashboard"))

    event = events.find_one({"_id": obj_id})
    if not event:
        flash("Event not found.", "danger")
        return redirect(url_for("dashboard"))

    if not _verify_event_staff_access(
        event,
        role,
        session["user_id"],
        session.get("user_email", "").lower(),
        session.get("user_department", "")
    ):
        flash("You do not have permission to generate a report for this event.", "danger")
        return redirect(url_for("dashboard"))

    registrations = list(
        event_registrations.find(
            {"$or": [{"event_id": str(event_id)}, {"event_id": obj_id}]}
        ).sort("registered_at", 1)
    )

    jm_doc = judge_marks.find_one({"event_id": str(event_id)}) or {}
    marks_participants = sorted(
        [p for p in (jm_doc.get("participants") or []) if p.get("total") is not None],
        key=lambda p: float(p.get("total") or 0),
        reverse=True
    )
    judge_names = [j.strip() for j in (event.get("judge_names") or []) if j and j.strip()]

    if request.args.get("format") != "csv":
        return render_template(
            "event_report.html",
            event=event,
            results=event.get("results") or {},
            registrations=registrations,
            marks_participants=marks_participants,
            judge_names=judge_names,
            generated_at=datetime.now().strftime("%Y-%m-%d %I:%M %p"),
        )

    import csv
    import io

    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(["CampVerse Event Report"])
    writer.writerow(["Generated At", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
    writer.writerow([])
    writer.writerow(["EVENT DETAILS"])
    writer.writerow(["Field", "Value"])

    results = event.get("results") or {}
    event_fields = [
        ("Event ID", str(event["_id"])),
        ("Event Title", event.get("title", "")),
        ("Organizing Department", event.get("organizing_department", "")),
        ("Category", event.get("category", "")),
        ("Date", event.get("date", "")),
        ("Time", event.get("time", "")),
        ("Venue", event.get("venue", "")),
        ("Status", event.get("status", "")),
        ("Participation Scope", event.get("participation_scope", "")),
        ("Coordinator", event.get("coordinator_name", "")),
        ("Coordinator Email", event.get("coordinator_email", "")),
        ("Capacity", event.get("max_seats") or "Unlimited"),
        ("Registrations", len(registrations)),
        ("Description", event.get("description", "")),
    ]
    writer.writerows(event_fields)

    writer.writerow([])
    writer.writerow(["OFFICIAL RESULTS"])
    writer.writerow(["Field", "Value"])
    writer.writerows([
        ("Result Status", results.get("status", "Not published")),
        ("1st Place", results.get("winner", "")),
        ("1st Place USN", results.get("winner_usn", "")),
        ("2nd Place", results.get("runner_up", "")),
        ("2nd Place USN", results.get("runner_up_usn", "")),
        ("3rd Place", results.get("third_place", "")),
        ("3rd Place USN", results.get("third_place_usn", "")),
        ("Remarks", results.get("remarks", "")),
    ])

    writer.writerow([])
    writer.writerow(["PARTICIPANT REGISTRATIONS"])
    writer.writerow([
        "S.No", "Participant Name", "USN", "Team Name", "Phone", "Email",
        "No. of Participants", "Team Members", "Registered At"
    ])
    for index, registration in enumerate(registrations, 1):
        participant_usn = registration.get("participant_usn") or registration.get("student_usn")
        if not participant_usn and registration.get("student_id"):
            try:
                student = users.find_one({"_id": ObjectId(registration["student_id"])})
                participant_usn = student.get("usn") if student else ""
            except Exception:
                participant_usn = ""

        registered_at = ""
        if registration.get("registered_at"):
            try:
                registered_at = datetime.fromtimestamp(
                    float(registration["registered_at"])
                ).strftime("%Y-%m-%d %I:%M %p")
            except (TypeError, ValueError):
                registered_at = str(registration["registered_at"])

        team_members = registration.get("team_members") or []
        team_summary = ", ".join(
            f"{member.get('name', '')} ({member.get('usn', '')})"
            for member in team_members
        ) or "Single Participant"

        writer.writerow([
            index,
            registration.get("participant_name") or registration.get("student_name", ""),
            participant_usn or "",
            registration.get("team_name", "") or "Solo",
            registration.get("student_phone", ""),
            registration.get("student_email", ""),
            registration.get("num_participants", 1),
            team_summary,
            registered_at,
        ])

    if marks_participants:
        writer.writerow([])
        writer.writerow(["MARKS GIVEN BY JUDGES"])
        writer.writerow(["Rank", "Participant", "USN", *judge_names, "Total Marks"])
        for idx, p in enumerate(marks_participants, 1):
            jscores = p.get("judge_scores") or {}
            writer.writerow([
                idx,
                p.get("name", ""),
                p.get("usn", ""),
                *[jscores.get(jn, "") for jn in judge_names],
                p.get("total", ""),
            ])

    writer.writerow([])
    writer.writerow(["SIGNATURES"])
    writer.writerow(["Event Coordinator Signature", event.get("coordinator_name", "")])
    writer.writerow(["Head of Department (HOD) Signature", f"{event.get('organizing_department', 'CSE')} Department"])

    clean_title = re.sub(r"[^a-zA-Z0-9_-]", "_", event.get("title", "event"))
    from flask import Response

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{clean_title}_report.csv"'
        },
    )


@app.route("/staff/reports/monthly")
def staff_monthly_report():
    role = session.get("user_role")
    if "user_id" not in session or role not in ["admin", "dept_rep"]:
        flash("Please log in as an Administrator or Department Representative to generate monthly reports.", "warning")
        return redirect(url_for("staff_login"))

    selected_month = request.args.get("month", "").strip()
    if not re.fullmatch(r"\d{4}-\d{2}", selected_month):
        selected_month = datetime.now().strftime("%Y-%m")

    try:
        month_dt = datetime.strptime(selected_month + "-01", "%Y-%m-%d")
        month_label = month_dt.strftime("%B %Y")
    except ValueError:
        month_label = selected_month

    query = {"date": {"$regex": f"^{re.escape(selected_month)}"}}
    if role == "dept_rep":
        dept = session.get("user_department", "CSE")
        query["organizing_department"] = dept
        scope_label = f"{dept} Department"
    else:
        scope_label = "All Departments (College-Wide)"

    month_events = list(events.find(query).sort("date", 1))
    report_items = []
    for ev in month_events:
        ev_id = str(ev["_id"])
        regs = list(event_registrations.find({"$or": [{"event_id": ev_id}, {"event_id": ev["_id"]}]}).sort("registered_at", 1))
        report_items.append({"event": ev, "registrations": regs})

    if request.args.get("format") == "csv":
        import csv
        import io
        from flask import Response

        output = io.StringIO()
        output.write("\ufeff")
        writer = csv.writer(output)
        writer.writerow([f"CampVerse Monthly Report - {month_label}", scope_label])
        writer.writerow(["Generated At", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
        writer.writerow([])
        writer.writerow(["S.No", "Event Title", "Department", "Category", "Date", "Venue", "Status", "Coordinator", "Registrations", "1st Place", "2nd Place", "3rd Place"])
        for idx, item in enumerate(report_items, 1):
            ev = item["event"]
            res = ev.get("results") or {}
            writer.writerow([
                idx,
                ev.get("title", ""),
                ev.get("organizing_department", ""),
                ev.get("category", ""),
                ev.get("date", ""),
                ev.get("venue", ""),
                ev.get("status", ""),
                ev.get("coordinator_name", ""),
                len(item["registrations"]),
                res.get("winner", ""),
                res.get("runner_up", ""),
                res.get("third_place", ""),
            ])

        return Response(
            output.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="CampVerse_Monthly_Report_{selected_month}.csv"'},
        )

    return render_template(
        "monthly_report.html",
        selected_month=selected_month,
        month_label=month_label,
        scope_label=scope_label,
        report_items=report_items,
        generated_at=datetime.now().strftime("%Y-%m-%d %I:%M %p"),
    )


# =========================================================
# ADMINISTRATOR DASHBOARD & ACCEPTING/REJECTING EVENTS
# =========================================================

@app.route("/admin/dashboard")
def admin_dashboard():
    if "user_id" not in session or session.get("user_role") != "admin":
        return redirect(url_for("login"))

    all_events = list(events.find().sort("created_at", -1))
    for e in all_events:
        check_and_update_event_completion(e)

    pending_events = [e for e in all_events if e.get("status") == "pending"]
    approved_events = [e for e in all_events if e.get("status") == "approved"]
    completed_events = [e for e in all_events if e.get("status") == "completed"]
    rejected_events = [e for e in all_events if e.get("status") == "rejected"]
    students = list(users.find({"role": "student"}).sort("created_at", -1))
    staff_members = list(users.find({"role": {"$in": ["admin", "dept_rep"]}}).sort("role", 1))
    total_registrations = event_registrations.count_documents({})

    return render_template(
        "admin_dashboard.html",
        all_events=all_events,
        pending_events=pending_events,
        approved_events=approved_events,
        completed_events=completed_events,
        rejected_events=rejected_events,
        students=students,
        staff_members=staff_members,
        total_students=len(students),
        total_registrations=total_registrations,
        standard_departments=STANDARD_DEPARTMENTS
    )


@app.route("/admin/dept-reps/add", methods=["POST"])
def admin_add_dept_rep():
    if "user_id" not in session or session.get("user_role") != "admin":
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    department = request.form.get("department", "CSE").strip()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "").strip()

    if not name or not email or not password:
        flash("Please fill in Name, Email, and Password for the new Department Representative.", "warning")
        return redirect(url_for("admin_dashboard"))

    if users.find_one({"email": email}):
        flash(f"An account with email '{email}' already exists.", "warning")
        return redirect(url_for("admin_dashboard"))

    users.insert_one({
        "name": name,
        "email": email,
        "phone": phone,
        "department": department,
        "role": "dept_rep",
        "password_hash": generate_password_hash(password),
        "email_verified": True,
        "created_at": time.time(),
    })
    flash(f"✅ Added Department Representative '{name}' ({department}).", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/dept-reps/<rep_id>/delete", methods=["POST"])
def admin_delete_dept_rep(rep_id):
    if "user_id" not in session or session.get("user_role") != "admin":
        flash("Unauthorized action.", "danger")
        return redirect(url_for("staff_login"))

    try:
        rep = users.find_one({"_id": ObjectId(rep_id), "role": "dept_rep"})
    except Exception:
        rep = None

    if not rep:
        flash("Department Representative not found.", "danger")
        return redirect(url_for("admin_dashboard"))

    users.delete_one({"_id": rep["_id"]})
    flash(f"🗑️ Removed Department Representative '{rep.get('name', rep.get('email'))}'.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/staff/students/<student_id>/modify", methods=["POST"])
def staff_modify_student(student_id):
    role = session.get("user_role")
    if "user_id" not in session or role not in ["admin", "dept_rep"]:
        flash("Only Administrators and Department Representatives can modify student details.", "danger")
        return redirect(url_for("staff_login"))

    redirect_target = "admin_dashboard" if role == "admin" else "dept_rep_dashboard"

    try:
        student = users.find_one({"_id": ObjectId(student_id), "role": "student"})
    except Exception:
        student = None

    if not student:
        flash("Student record not found.", "danger")
        return redirect(url_for(redirect_target))

    if role == "dept_rep":
        rep_dept = (session.get("user_department") or "CSE").upper()
        stu_dept = (student.get("department") or get_dept_from_usn(student.get("usn", ""))).upper()
        if stu_dept != rep_dept:
            flash("Unauthorized: You can only modify students in your own department.", "danger")
            return redirect(url_for("dept_rep_dashboard"))

    name = request.form.get("name", "").strip()
    usn = request.form.get("usn", "").strip().upper()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    department = request.form.get("department", "").strip() or student.get("department") or get_dept_from_usn(usn)

    if role == "dept_rep":
        department = session.get("user_department", department)

    if not name or not usn or not email or not phone:
        flash("All student fields (Name, USN, Email, Phone) are required.", "warning")
        return redirect(url_for(redirect_target))

    if not re.fullmatch(r'^4[A-Za-z]{2}\d{2}[A-Za-z]{2,3}\d{3}[A-Za-z]*$', usn, re.IGNORECASE):
        flash(f"⚠️ Invalid USN format ('{usn}'). Example: 4HG24CS001.", "danger")
        return redirect(url_for(redirect_target))

    if not re.fullmatch(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email):
        flash("⚠️ Please enter a valid email address.", "danger")
        return redirect(url_for(redirect_target))

    if not re.fullmatch(r"[6-9][0-9]{9}", phone):
        flash("⚠️ Please enter a valid 10-digit phone number starting with 6-9.", "danger")
        return redirect(url_for(redirect_target))

    duplicate = users.find_one({
        "_id": {"$ne": student["_id"]},
        "$or": [{"email": email}, {"phone": phone}, {"usn": usn}]
    })
    if duplicate:
        flash("⚠️ Another user already exists with that email, phone, or USN.", "danger")
        return redirect(url_for(redirect_target))

    update_result = users.update_one(
        {"_id": student["_id"]},
        {"$set": {
            "name": name,
            "usn": usn,
            "email": email,
            "phone": phone,
            "department": department,
            "updated_at": time.time(),
            "updated_by": role
        }}
    )
    if update_result.matched_count != 1:
        flash("Student record could not be updated. Please try again.", "danger")
        return redirect(url_for(redirect_target))

    event_registrations.update_many(
        {
            "$or": [
                {"student_id": str(student["_id"])},
                {"student_id": student["_id"]},
                {"student_usn": {"$regex": f"^{re.escape(student.get('usn', ''))}$", "$options": "i"}}
            ]
        },
        {
            "$set": {
                "student_name": name,
                "student_usn": usn,
                "student_email": email,
                "student_phone": phone,
                "student_department": department
            }
        }
    )
    flash(f"✏️ Student details updated for {name} ({usn}).", "success")
    redirect_url = url_for(redirect_target)
    if role == "admin":
        redirect_url += "?tab=students"
    return redirect(redirect_url)


@app.route("/admin/events/<event_id>/approve", methods=["POST"])
def admin_approve_event(event_id):
    if "user_id" not in session or session.get("user_role") != "admin":
        return redirect(url_for("login"))

    res = events.update_one(
        {"_id": ObjectId(event_id)},
        {"$set": {"status": "approved", "approved_at": time.time()}}
    )

    if res.modified_count > 0:
        event = events.find_one({"_id": ObjectId(event_id)})
        flash(f"✓ Event '{event.get('title')}' ACCEPTED and published! It is now live for student registrations.", "success")

        # Notify eligible students of the newly approved event (bulk new-event notification)
        send_bulk_new_event_notifications(event)

        # Notify assigned coordinator that the event is approved
        coord_email = event.get("coordinator_email")
        if coord_email and MAIL_USERNAME and MAIL_PASSWORD:
            try:
                coord_msg = EmailMessage()
                coord_msg["Subject"] = f"CampVerse - Event Approved: {event.get('title')}"
                coord_msg["From"] = MAIL_USERNAME
                coord_msg["To"] = coord_email
                coord_msg.set_content(
                    f"Hello {event.get('coordinator_name', 'Coordinator')},\n\n"
                    f"Your event '{event.get('title')}' has been APPROVED by the Administrator and is now live for student registrations!\n"
                    f"Event Security Key: {event.get('security_key_raw', 'Check your previous email')}\n\n"
                    f"Regards,\nCampVerse Team"
                )
                with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
                    server.starttls()
                    server.login(MAIL_USERNAME, MAIL_PASSWORD)
                    server.send_message(coord_msg)
            except Exception as e:
                print(f"[AdminApprove] Failed to notify coordinator {coord_email}: {e}")

        # Notify already-registered students of approval
        regs = list(event_registrations.find({"event_id": str(event["_id"])}))
        for r in regs:
            student_email = r.get("student_email")
            if student_email:
                try:
                    # Generic notification sending (reusing existing email function logic or simple email sending)
                    message = EmailMessage()
                    message["Subject"] = f"Event Approved: {event.get('title')}"
                    message["From"] = MAIL_USERNAME
                    message["To"] = student_email
                    message.set_content(f"The event '{event.get('title')}' you registered for has been approved and is now live!")
                    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
                        server.starttls()
                        server.login(MAIL_USERNAME, MAIL_PASSWORD)
                        server.send_message(message)
                except Exception as e:
                    print(f"Failed to notify {student_email}: {e}")

    else:
        flash("Event not found or already approved.", "warning")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/events/<event_id>/reject", methods=["POST"])
def admin_reject_event(event_id):
    if "user_id" not in session or session.get("user_role") != "admin":
        return redirect(url_for("login"))

    events.update_one(
        {"_id": ObjectId(event_id)},
        {"$set": {"status": "rejected", "rejected_at": time.time()}}
    )

    flash("Event rejected.", "info")
    return redirect(url_for("admin_dashboard"))


# Secret Code & Individual Credentials Login for Staff (Admin, Dept Rep, Coordinator)
@app.route("/staff-login", methods=["GET", "POST"])
def staff_login():
    if request.method == "GET":
        return render_template("staff_login.html", active_tab="individual")

    auth_type = request.form.get("auth_type", "individual")

    if auth_type == "individual":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not email or not password:
            return render_template("staff_login.html", error="Please enter your email and password.", active_tab="individual")

        if email == ADMIN_EMAIL.lower() and hmac.compare_digest(password, ADMIN_PASSWORD):
            user = users.find_one({"role": "admin"})
            if not user:
                res = users.insert_one({
                    "name": "System Administrator",
                    "email": ADMIN_EMAIL.lower(),
                    "phone": ADMIN_PHONE,
                    "password_hash": generate_password_hash(ADMIN_PASSWORD),
                    "role": "admin",
                    "department": "All",
                    "secret_code": ADMIN_SECRET_CODE,
                    "email_verified": True,
                    "created_at": time.time()
                })
                user = users.find_one({"_id": res.inserted_id})
            else:
                users.update_one(
                    {"_id": user["_id"]},
                    {"$set": {"email": ADMIN_EMAIL.lower(), "password_hash": generate_password_hash(ADMIN_PASSWORD)}}
                )
        else:
            user = users.find_one({"email": email, "role": {"$in": ["dept_rep", "coordinator", "admin", "judge"]}})
            if not user or not check_password_hash(user.get("password_hash", ""), password):
                return render_template("staff_login.html", error="Invalid credentials. Please verify your staff email and password.", active_tab="individual")

        session.clear()
        session["user_id"] = str(user["_id"])
        session["user_name"] = user.get("name", "Staff Member")
        session["user_role"] = user.get("role")
        session["user_email"] = user.get("email", "")
        session["user_phone"] = user.get("phone", "")
        session["user_department"] = user.get("department", "CSE")

        return redirect(url_for("home"))

    else:
        secret_code = request.form.get("secret_code", "").strip()

        if not secret_code:
            return render_template("staff_login.html", error="Enter your event secret passcode.", active_tab="secret")

        # Check coordinator event secret passcode first (primary or any assigned_coordinators entry)
        sc_upper = secret_code.upper()
        event = events.find_one({"security_key_raw": {"$in": [secret_code, sc_upper]}})
        matched_coord_entry = None
        if not event:
            event = events.find_one({"assigned_coordinators.security_key_raw": {"$in": [secret_code, sc_upper]}})
            if event:
                for ac in (event.get("assigned_coordinators") or []):
                    if (ac.get("security_key_raw") or "").upper() == sc_upper:
                        matched_coord_entry = ac
                        break

        if event:
            if matched_coord_entry:
                user = users.find_one({"_id": ObjectId(matched_coord_entry["id"])}) if matched_coord_entry.get("id") else None
                if not user and matched_coord_entry.get("email"):
                    user = users.find_one({"email": matched_coord_entry["email"].lower(), "role": "coordinator"})
            else:
                user = users.find_one({"_id": ObjectId(event["coordinator_id"])}) if event.get("coordinator_id") else None
                if not user and event.get("coordinator_email"):
                    user = users.find_one({"email": event.get("coordinator_email").lower(), "role": "coordinator"})

            if not user:
                return render_template("staff_login.html", error="Assigned coordinator account not found for this event.", active_tab="secret")

            session.clear()
            session["user_id"] = str(user["_id"])
            session["user_name"] = user.get("name", (matched_coord_entry or {}).get("name") or event.get("coordinator_name", "Coordinator"))
            session["user_role"] = user.get("role", "coordinator")
            session["user_email"] = user.get("email", "")
            session["user_phone"] = user.get("phone", "")
            session["user_department"] = user.get("department", event.get("organizing_department", "CSE"))
            session["unlocked_events"] = [str(event["_id"])]

            return redirect(url_for("coordinator_dashboard"))

        # Check judge secret passcode (super key)
        judge_event = events.find_one({"judge_secret_key_raw": secret_code.upper()})
        if not judge_event:
            judge_event = events.find_one({"judge_secret_key_hash": hash_security_key(secret_code)})

        if judge_event:
            all_judge_names = [j.strip() for j in (judge_event.get("judge_names") or []) if j and j.strip()]
            if not all_judge_names:
                return render_template("staff_login.html", error="No judges have been assigned to this event yet.", active_tab="secret")

            existing_jm = judge_marks.find_one({"event_id": str(judge_event["_id"])}) or {}
            submitted_judges = set((existing_jm.get("judge_submissions") or {}).keys())
            logged_in_judges = set(judge_event.get("logged_in_judges") or [])
            taken_judges = submitted_judges | logged_in_judges
            available_judges = [j for j in all_judge_names if j not in taken_judges]

            if not available_judges:
                return render_template("staff_login.html", error="All assigned judges have already logged in or submitted marks for this event.", active_tab="secret")

            selected_judge = request.form.get("selected_judge_name", "").strip()
            if not selected_judge:
                return render_template(
                    "staff_login.html",
                    active_tab="secret",
                    judge_event=judge_event,
                    judge_names=available_judges,
                    entered_secret_code=secret_code
                )

            if selected_judge not in available_judges:
                return render_template(
                    "staff_login.html",
                    active_tab="secret",
                    judge_event=judge_event,
                    judge_names=available_judges,
                    entered_secret_code=secret_code,
                    error="This judge has already logged in or is invalid. Please select your own name."
                )

            events.update_one(
                {"_id": judge_event["_id"]},
                {"$addToSet": {"logged_in_judges": selected_judge}}
            )

            session.clear()
            session["user_id"] = f"judge:{judge_event['_id']}:{selected_judge}"
            session["user_name"] = selected_judge
            session["user_role"] = "judge"
            session["judge_event_id"] = str(judge_event["_id"])
            session["judge_name"] = selected_judge
            session["unlocked_judge_events"] = [str(judge_event["_id"])]
            return redirect(url_for("judge_enter_marks", event_id=str(judge_event["_id"])))

        return render_template("staff_login.html", error="Invalid event secret passcode. Enter a valid Coordinator or Judge secret key.", active_tab="secret")


# Logout
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
