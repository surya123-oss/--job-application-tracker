
from pydantic import BaseModel, Field, field_validator
from typing import Optional
from datetime import date


class JobApplication(BaseModel):
    company: str = Field(..., min_length=1)
    job_title: str = Field(..., min_length=1)
    location: Optional[str] = ""
    job_type: Optional[str] = ""
    salary: Optional[str] = ""
    application_date: Optional[date] = None
    interview_date: Optional[date] = None
    status: str = "Applied"
    job_link: Optional[str] = ""
    notes: Optional[str] = ""

    @field_validator("company", "job_title")
    @classmethod
    def validate_required_text(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be empty")
        return value

    @field_validator("status")
    @classmethod
    def validate_status(cls, value):
        allowed_statuses = [
            "Applied",
            "Under Review",
            "Interview",
            "Offer",
            "Rejected"
        ]
        if value not in allowed_statuses:
            raise ValueError("Invalid application status")
        return value

    @field_validator("job_link")
    @classmethod
    def validate_job_link(cls, value):
        if value and not value.startswith(("http://", "https://")):
            raise ValueError("Job link must start with http:// or https://")
        return value
