from sqlalchemy.orm import Session

from .models import SystemLog


def write_log(db: Session, action: str, message: str, username: str = "system", level: str = "INFO") -> None:
    db.add(SystemLog(level=level, action=action, message=message, username=username))
    db.commit()
