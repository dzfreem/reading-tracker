from pydantic import BaseModel, EmailStr, Field
from typing import Literal, Optional
from pydantic import BaseModel, Field, model_validator

BookStatus = Literal["want_to_read", "reading", "finished"]

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=5, max_length=128)
    daily_page_goal: int = Field(default=20, ge=1, le=2000)

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

class UserResponse(BaseModel):
    id: int
    email: EmailStr
    daily_page_goal: int

class BookCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    author: str = Field(default="", max_length=200)
    total_pages: int = Field(..., gt=0)
    current_page: int = Field(default=0, ge=0)
    status: BookStatus = "reading"

    @model_validator(mode="after")
    def check_pages(self):
        if self.current_page > self.total_pages:
            raise ValueError("current_page cannot exceed total_pages")
        return self

class BookUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_legnth=200)
    author: str | None = Field(default=None, min_length=1, max_length=200)
    total_pages: int | None = Field(default=None, ge=1, le=50000)
    pages_read: int | None = Field(default=None, ge=1, le=50000)
    status: BookStatus | None = None

class BookResponse(BaseModel):
    id: int
    title: str
    author: str
    total_pages: int
    pages_read: int
    status: BookStatus
    created_at_utc: str