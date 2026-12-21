
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from sqlite3 import IntegrityError
import os
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from database import get_connection, create_table
from models import JobApplication
from auth import hash_password, verify_password


app = FastAPI(title="Job Application Tracker")

# Session configuration
SECRET_KEY = os.getenv(
    "SECRET_KEY",
    "development-only-secret-key"
)

app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=True
)

# Connect CSS and HTML templates
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# Create database tables
create_table()


# Check whether a user is logged in
def get_current_user(request: Request):
    user_id = request.session.get("user_id")

    if not user_id:
        return None

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    )

    user = cursor.fetchone()
    connection.close()

    return user


# -------------------------
# REGISTER
# -------------------------

@app.get("/register")
def register_page(request: Request):
    if get_current_user(request):
        return RedirectResponse("/", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="register.html",
        context={"error": None}
    )


@app.post("/register")
def register(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...)
):
    name = name.strip()
    email = email.strip().lower()

    if not name or not email:
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"error": "Please enter your name and email."}
        )

    if len(password) < 8:
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"error": "Password must contain at least 8 characters."}
        )

    connection = get_connection()
    cursor = connection.cursor()

    try:
        # Check whether this is the first registered account
        cursor.execute("SELECT COUNT(*) FROM users")
        existing_users = cursor.fetchone()[0]

        # Create the new user
        cursor.execute("""
            INSERT INTO users (name, email, password)
            VALUES (?, ?, ?)
        """, (name, email, hash_password(password)))

        user_id = cursor.lastrowid

        # Give old applications to the first registered account only
        if existing_users == 0:
            cursor.execute("""
                UPDATE job_applications
                SET user_id = ?
                WHERE user_id IS NULL
            """, (user_id,))

        connection.commit()

    except IntegrityError:
        connection.close()

        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"error": "This email is already registered."}
        )

    connection.close()

    request.session.clear()
    request.session["user_id"] = user_id
    request.session["user_name"] = name

    return RedirectResponse("/", status_code=303)


# -------------------------
# LOGIN
# -------------------------

@app.get("/login")
def login_page(request: Request):
    if get_current_user(request):
        return RedirectResponse("/", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": None}
    )


@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...)
):
    email = email.strip().lower()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    )

    user = cursor.fetchone()
    connection.close()

    if user is None or not verify_password(password, user["password"]):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": "Invalid email address or password."}
        )

    request.session.clear()
    request.session["user_id"] = user["id"]
    request.session["user_name"] = user["name"]

    return RedirectResponse("/", status_code=303)


# -------------------------
# LOGOUT
# -------------------------

@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# -------------------------
# USER PROFILE
# -------------------------

@app.get("/profile")
def profile_page(request: Request):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "user": user,
            "success": None,
            "error": None
        }
    )


@app.post("/profile")
def update_profile(
    request: Request,
    name: str = Form(...)
):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    name = name.strip()

    if not name:
        return templates.TemplateResponse(
            request=request,
            name="profile.html",
            context={
                "user": user,
                "success": None,
                "error": "Name cannot be empty."
            }
        )

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "UPDATE users SET name = ? WHERE id = ?",
        (name, user["id"])
    )

    connection.commit()
    connection.close()

    request.session["user_name"] = name

    updated_user = get_current_user(request)

    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "user": updated_user,
            "success": "Your profile has been updated!",
            "error": None
        }
    )


# -------------------------
# CHANGE PASSWORD
# -------------------------

@app.post("/change-password")
def change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...)
):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    def show_password_error(message):
        return templates.TemplateResponse(
            request=request,
            name="profile.html",
            context={
                "user": user,
                "success": None,
                "error": message
            }
        )

    if not verify_password(current_password, user["password"]):
        return show_password_error("Your current password is incorrect.")

    if len(new_password) < 8:
        return show_password_error(
            "New password must contain at least 8 characters."
        )

    if new_password != confirm_password:
        return show_password_error("New passwords do not match.")

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "UPDATE users SET password = ? WHERE id = ?",
        (hash_password(new_password), user["id"])
    )

    connection.commit()
    connection.close()

    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "user": get_current_user(request),
            "success": "Your password has been changed successfully!",
            "error": None
        }
    )

# -------------------------
# FORGOT PASSWORD
# -------------------------

@app.get("/forgot-password")
def forgot_password_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="forgot-password.html",
        context={
            "success": None,
            "error": None
        }
    )


@app.post("/forgot-password")
def forgot_password(
    request: Request,
    email: str = Form(...)
):
    email = email.strip().lower()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    )

    user = cursor.fetchone()

    if user:
        # Generate a secure random token
        token = secrets.token_urlsafe(32)

        # Store only the token hash in the database
        token_hash = hashlib.sha256(token.encode()).hexdigest()

        # Token expires after 30 minutes
        expires_at = (
            datetime.now(timezone.utc) + timedelta(minutes=30)
        ).isoformat()

        # Remove previous reset tokens for this user
        cursor.execute(
            "DELETE FROM password_reset_tokens WHERE user_id = ?",
            (user["id"],)
        )

        cursor.execute("""
            INSERT INTO password_reset_tokens
            (user_id, token_hash, expires_at)
            VALUES (?, ?, ?)
        """, (user["id"], token_hash, expires_at))

        connection.commit()

        # Development only: print reset link in Command Prompt
        reset_link = (
            f"{request.base_url}reset-password?token={token}"
        )

        print("\nPASSWORD RESET LINK (DEVELOPMENT ONLY):")
        print(reset_link)
        print()

    connection.close()

    # Same response whether the email exists or not
    return templates.TemplateResponse(
        request=request,
        name="forgot-password.html",
        context={
            "success": (
                "If an account exists with that email, "
                "a password reset link has been generated."
            ),
            "error": None
        }
    )


# -------------------------
# RESET PASSWORD PAGE
# -------------------------

@app.get("/reset-password")
def reset_password_page(
    request: Request,
    token: str
):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM password_reset_tokens
        WHERE token_hash = ?
    """, (token_hash,))

    reset_record = cursor.fetchone()
    connection.close()

    if reset_record is None:
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired password reset link."
        )

    expires_at = datetime.fromisoformat(reset_record["expires_at"])

    if expires_at <= datetime.now(timezone.utc):
        raise HTTPException(
            status_code=400,
            detail="This password reset link has expired."
        )

    return templates.TemplateResponse(
        request=request,
        name="reset-password.html",
        context={
            "token": token,
            "error": None
        }
    )


# -------------------------
# SAVE NEW PASSWORD
# -------------------------

@app.post("/reset-password")
def reset_password(
    request: Request,
    token: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...)
):
    if len(new_password) < 8:
        return templates.TemplateResponse(
            request=request,
            name="reset-password.html",
            context={
                "token": token,
                "error": "Password must contain at least 8 characters."
            }
        )

    if new_password != confirm_password:
        return templates.TemplateResponse(
            request=request,
            name="reset-password.html",
            context={
                "token": token,
                "error": "Passwords do not match."
            }
        )

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM password_reset_tokens
        WHERE token_hash = ?
    """, (token_hash,))

    reset_record = cursor.fetchone()

    if reset_record is None:
        connection.close()
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired password reset link."
        )

    expires_at = datetime.fromisoformat(reset_record["expires_at"])

    if expires_at <= datetime.now(timezone.utc):
        cursor.execute(
            "DELETE FROM password_reset_tokens WHERE id = ?",
            (reset_record["id"],)
        )
        connection.commit()
        connection.close()

        raise HTTPException(
            status_code=400,
            detail="This password reset link has expired."
        )

    # Update the user's password
    cursor.execute("""
        UPDATE users
        SET password = ?
        WHERE id = ?
    """, (
        hash_password(new_password),
        reset_record["user_id"]
    ))

    # Delete all reset tokens belonging to this user
    cursor.execute(
        "DELETE FROM password_reset_tokens WHERE user_id = ?",
        (reset_record["user_id"],)
    )

    connection.commit()
    connection.close()

    return RedirectResponse("/login", status_code=303)

# -------------------------
# DASHBOARD
# -------------------------

@app.get("/")
def dashboard(request: Request, search: str = "", status: str = ""):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    user_id = user["id"]

    connection = get_connection()
    cursor = connection.cursor()

    query = """
        SELECT * FROM job_applications
        WHERE user_id = ?
    """
    values = [user_id]

    if search:
        query += """
            AND (
                company LIKE ?
                OR job_title LIKE ?
                OR location LIKE ?
            )
        """
        search_value = f"%{search}%"
        values.extend([search_value, search_value, search_value])

    if status:
        query += " AND status = ?"
        values.append(status)

    query += " ORDER BY id DESC"

    cursor.execute(query, values)
    jobs = cursor.fetchall()

    cursor.execute(
        "SELECT COUNT(*) FROM job_applications WHERE user_id = ?",
        (user_id,)
    )
    total = cursor.fetchone()[0]

    stats = {}

    for item in ["Applied", "Under Review", "Interview", "Offer", "Rejected"]:
        cursor.execute("""
            SELECT COUNT(*)
            FROM job_applications
            WHERE user_id = ? AND status = ?
        """, (user_id, item))

        stats[item] = cursor.fetchone()[0]

    connection.close()

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "jobs": jobs,
            "total": total,
            "stats": stats,
            "search": search,
            "status": status,
            "user": user
        }
    )


# -------------------------
# ADD JOB
# -------------------------

@app.get("/add")
def add_job_page(request: Request):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="add-job.html",
        context={"user": user}
    )


@app.post("/add")
def add_job(
    request: Request,
    company: str = Form(...),
    job_title: str = Form(...),
    location: str = Form(""),
    job_type: str = Form(""),
    salary: str = Form(""),
    application_date: str = Form(""),
    interview_date: str = Form(""),
    status: str = Form("Applied"),
    job_link: str = Form(""),
    notes: str = Form("")
):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    try:
        job = JobApplication(
            company=company,
            job_title=job_title,
            location=location,
            job_type=job_type,
            salary=salary,
            application_date=application_date or None,
            interview_date=interview_date or None,
            status=status,
            job_link=job_link,
            notes=notes
        )
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO job_applications
        (user_id, company, job_title, location, job_type, salary,
         application_date, interview_date, status, job_link, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user["id"],
        job.company,
        job.job_title,
        job.location,
        job.job_type,
        job.salary,
        str(job.application_date) if job.application_date else None,
        str(job.interview_date) if job.interview_date else None,
        job.status,
        job.job_link,
        job.notes
    ))

    connection.commit()
    connection.close()

    return RedirectResponse("/", status_code=303)


# -------------------------
# VIEW JOB
# -------------------------

@app.get("/job/{job_id}")
def job_detail(request: Request, job_id: int):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM job_applications
        WHERE id = ? AND user_id = ?
    """, (job_id, user["id"]))

    job = cursor.fetchone()
    connection.close()

    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")

    return templates.TemplateResponse(
        request=request,
        name="job-detail.html",
        context={"job": job, "user": user}
    )


# -------------------------
# EDIT JOB PAGE
# -------------------------

@app.get("/edit/{job_id}")
def edit_job_page(request: Request, job_id: int):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM job_applications
        WHERE id = ? AND user_id = ?
    """, (job_id, user["id"]))

    job = cursor.fetchone()
    connection.close()

    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")

    return templates.TemplateResponse(
        request=request,
        name="edit-job.html",
        context={"job": job, "user": user}
    )


# -------------------------
# UPDATE JOB
# -------------------------

@app.post("/edit/{job_id}")
def update_job(
    request: Request,
    job_id: int,
    company: str = Form(...),
    job_title: str = Form(...),
    location: str = Form(""),
    job_type: str = Form(""),
    salary: str = Form(""),
    application_date: str = Form(""),
    interview_date: str = Form(""),
    status: str = Form("Applied"),
    job_link: str = Form(""),
    notes: str = Form("")
):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    try:
        job = JobApplication(
            company=company,
            job_title=job_title,
            location=location,
            job_type=job_type,
            salary=salary,
            application_date=application_date or None,
            interview_date=interview_date or None,
            status=status,
            job_link=job_link,
            notes=notes
        )
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE job_applications
        SET company = ?, job_title = ?, location = ?, job_type = ?,
            salary = ?, application_date = ?, interview_date = ?,
            status = ?, job_link = ?, notes = ?
        WHERE id = ? AND user_id = ?
    """, (
        job.company,
        job.job_title,
        job.location,
        job.job_type,
        job.salary,
        str(job.application_date) if job.application_date else None,
        str(job.interview_date) if job.interview_date else None,
        job.status,
        job.job_link,
        job.notes,
        job_id,
        user["id"]
    ))

    updated = cursor.rowcount

    connection.commit()
    connection.close()

    if updated == 0:
        raise HTTPException(status_code=404, detail="Job not found")

    return RedirectResponse("/", status_code=303)


# -------------------------
# DELETE JOB
# -------------------------

@app.post("/delete/{job_id}")
def delete_job(request: Request, job_id: int):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        DELETE FROM job_applications
        WHERE id = ? AND user_id = ?
    """, (job_id, user["id"]))

    connection.commit()
    connection.close()

    return RedirectResponse("/", status_code=303)
