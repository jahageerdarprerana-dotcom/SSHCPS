from secure_core import get_db, hash_password
from getpass import getpass

password = getpass("Create a password for demo accounts: ")

if len(password) < 12:
    raise SystemExit("Password must contain at least 12 characters.")

accounts = [
    ("shop_customer", "shop.local", "CUSTOMER"),
    ("shop_seller", "shop.local", "SELLER"),
    ("shop_admin", "shop.local", "ADMIN"),

    ("bank_customer", "bank.local", "CUSTOMER"),
    ("bank_employee", "bank.local", "EMPLOYEE"),
    ("bank_admin", "bank.local", "ADMIN"),

    ("college_student", "college.local", "STUDENT"),
    ("college_faculty", "college.local", "FACULTY"),
    ("college_admin", "college.local", "ADMIN")
]

with get_db() as conn:
    for username, domain, role in accounts:
        conn.execute("""
            INSERT INTO users (username, password_hash)
            VALUES (%s, %s)
            ON CONFLICT (username) DO NOTHING
        """, (username, hash_password(password)))

        conn.execute("""
            INSERT INTO user_roles
            (user_id, application_id, role)
            SELECT u.id, a.id, %s
            FROM users u, applications a
            WHERE u.username = %s AND a.domain = %s
            ON CONFLICT DO NOTHING
        """, (role, username, domain))

        print(f"{username} | {domain} | {role}")

print("Demo users and application roles created successfully.")
