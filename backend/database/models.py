from datetime import datetime
from sqlalchemy import Column, DateTime, Float, Integer, JSON, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    scan_id = Column(String, unique=True, index=True)
    ecosystem = Column(String)
    package = Column(String, index=True)
    version = Column(String)
    previous_version = Column(String, nullable=True)
    decision = Column(String)
    score = Column(Float)
    evidence = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)
