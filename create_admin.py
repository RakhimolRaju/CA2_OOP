from app import app, db, User
from werkzeug.security import generate_password_hash

# Change these if you like
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"
ADMIN_DEPT = "Security"

with app.app_context():
    # Check if admin already exists
    existing = User.query.filter_by(username=ADMIN_USERNAME).first()
    if existing:
        print("Admin user already exists.")
    else:
        admin = User(
            username=ADMIN_USERNAME,
            password_hash=generate_password_hash(ADMIN_PASSWORD),
            role="admin",
            department=ADMIN_DEPT
        )
        db.session.add(admin)
        db.session.commit()
        print(f"Admin user created: {ADMIN_USERNAME} / {ADMIN_PASSWORD}")
