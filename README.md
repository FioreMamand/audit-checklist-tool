# audit-checklist-tool
Developed an Automated Audit Checklist Tool in Python to test basic security controls such as password strength and file access permissions, demonstrating process automation and risk awareness

import os
from datetime import datetime, timedelta
import re

def check_password_strength(password: str) -> bool:
    """
    Checks if a password is at least 8 characters long and contains at least one digit
    and one special character.
    Returns True if it meets all criteria, False otherwise.
    """
    min_length = 8
    has_digit = any(char.isdigit() for char in password)
    has_special_char = not all(c.isalnum() for c in password)
    
    return len(password) >= min_length and has_digit and has_special_char

def check_file_access(filepath: str) -> bool:
    """
    Simulates checking if a file or directory has restricted access.
    Returns True if read and write permissions are denied, False otherwise.
    """
    if not os.path.exists(filepath):
        return False
    
    can_read = os.access(filepath, os.R_OK)
    can_write = os.access(filepath, os.W_OK)
    
    return not can_read and not can_write

def check_last_login(last_login_date_str: str, max_days: int) -> bool:
    """
    Checks if the last login date is not older than a specified number of days.
    The date string should be in 'YYYY-MM-DD' format.
    """
    try:
        last_login_date = datetime.strptime(last_login_date_str, '%Y-%m-%d')
        threshold_date = datetime.now() - timedelta(days=max_days)
        return last_login_date > threshold_date
    except ValueError:
        return False

def main():
    """
    Main function to run all security control checks with a concise report.
    """
    print("--- Running Security Control Checks ---")
    
    test_cases = [
        ("Password Strength", check_password_strength, "MySecureP@ssw0rd123"),
        ("Password Strength", check_password_strength, "short"),
        ("Password Strength", check_password_strength, "mypasswordislongenough"),
        ("File Access", check_file_access, "/root"),
        ("Last Login", lambda d: check_last_login(d, 90), "2025-08-25"),
        ("Last Login", lambda d: check_last_login(d, 90), "2024-01-15"),
    ]

    for name, func, data in test_cases:
        result = func(data)
        print(f"{name} check for '{data}': {'PASSED' if result else 'FAILED'}")

if __name__ == "__main__":
    main()
