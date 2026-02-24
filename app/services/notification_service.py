import random
import string
import httpx
from ..core.security import settings

class NotificationService:
    @staticmethod
    async def send_email_otp(email: str, otp: str):
        # Simulation of sending email via SendGrid/AWS SES
        print(f"DEBUG: Sending Email OTP {otp} to {email}")
        # In production:
        # async with httpx.AsyncClient() as client:
        #     await client.post("https://api.sendgrid.com/v3/mail/send", ...)
        return True

    @staticmethod
    async def send_sms_otp(mobile: str, otp: str):
        # Simulation of sending SMS via Twilio/MSG91
        print(f"DEBUG: Sending SMS OTP {otp} to {mobile}")
        # In production:
        # async with httpx.AsyncClient() as client:
        #     await client.post(f"https://api.twilio.com/2010-04-01/Accounts/{settings.TWILIO_ACCOUNT_SID}/Messages.json", ...)
        return True

def generate_otp(length: int = 6) -> str:
    return "".join(random.choices(string.digits, k=length))
