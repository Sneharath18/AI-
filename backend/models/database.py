from sqlalchemy import create_engine, Column, String, Float, Integer, DateTime, JSON, ForeignKey, func
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime
import uuid
from backend.config import settings

DATABASE_URL = settings.database_url

engine = create_engine(
    DATABASE_URL,
    connect_args={
        "check_same_thread": False} if "sqlite" in DATABASE_URL else {},
    echo=False
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    input = Column(String, nullable=False)
    input_type = Column(String, nullable=False)  # url, email, sms
    verdict = Column(String, nullable=False)  # phishing, suspicious, safe
    confidence = Column(Float, nullable=False)
    response_ms = Column(Integer, nullable=False)
    scan_data = Column(JSON, nullable=True)  # Full result blob
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    ip_address = Column(String, nullable=True)  # Hashed requestor IP

    threats = relationship("Threat", back_populates="scan")


class Threat(Base):
    __tablename__ = "threats"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)
    feature_name = Column(String, nullable=False)
    shap_value = Column(Float, nullable=False)
    direction = Column(String, nullable=False)  # phishing, safe

    scan = relationship("Scan", back_populates="threats")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    Base.metadata.create_all(bind=engine)


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully")
