import smtplib
from email.mime.text import MIMEText

msg = MIMEText("Test email from InsiderGuard")
msg["Subject"] = "SMTP Test"
msg["From"] = "20029508@mydbs.ie"
msg["To"] = "20029508@mydbs.ie"

server = smtplib.SMTP("smtp.office365.com", 587)
server.starttls()
server.login("20029508@mydbs.ie", "nX2NA.lG")
server.sendmail(msg["From"], [msg["To"]], msg.as_string())
server.quit()

print("Email sent!")
