from app import app, db, User
from werkzeug.security import generate_password_hash

USERNAME = "employee1"        # change if you want
PASSWORD = "emp123"           # change if you want
DEPARTMENT = "IT"             # optional

with app.app_context():
    existing = User.query.filter_by(username=USERNAME).first()
    if existing:
        print("User already exists.")
    else:
        user = User(
            username=USERNAME,
            password_hash=generate_password_hash(PASSWORD),
            role="user",
            department=DEPARTMENT
        )
        db.session.add(user)
        db.session.commit()
        print(f"Employee created: {USERNAME} / {PASSWORD}")
