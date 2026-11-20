from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.db.session import Base

def now(): return datetime.now(timezone.utc)

class User(Base):
    __tablename__='users'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    email: Mapped[str]=mapped_column(String(320),unique=True,index=True)
    password_hash: Mapped[str]=mapped_column(Text)
    display_name: Mapped[str]=mapped_column(String(120),default='')
    is_active: Mapped[bool]=mapped_column(Boolean,default=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class Team(Base):
    __tablename__='teams'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    name: Mapped[str]=mapped_column(String(120))
    owner_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class TeamMember(Base):
    __tablename__='team_members'; __table_args__=(UniqueConstraint('team_id','user_id'),)
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    team_id: Mapped[str]=mapped_column(String(36),ForeignKey('teams.id',ondelete='CASCADE'),index=True)
    user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True)
    role: Mapped[str]=mapped_column(String(20),default='member')

class MonitoringTarget(Base):
    __tablename__='monitoring_targets'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    user_id: Mapped[str|None]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),nullable=True,index=True)
    guest_session_id: Mapped[str|None]=mapped_column(String(128),nullable=True,index=True)
    target: Mapped[str]=mapped_column(Text)
    kind: Mapped[str]=mapped_column(String(30),default='url')
    enabled: Mapped[bool]=mapped_column(Boolean,default=True)
    interval_minutes: Mapped[int]=mapped_column(Integer,default=60)
    last_status: Mapped[str]=mapped_column(String(30),default='pending')
    last_scan_id: Mapped[str|None]=mapped_column(String(36),nullable=True)
    last_checked_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class Subscription(Base):
    __tablename__='subscriptions'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),unique=True,index=True)
    plan: Mapped[str]=mapped_column(String(30),default='free')
    status: Mapped[str]=mapped_column(String(30),default='active')
    provider_customer_id: Mapped[str|None]=mapped_column(String(160),nullable=True)
    provider_subscription_id: Mapped[str|None]=mapped_column(String(160),nullable=True)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,onupdate=now)

class UserSetting(Base):
    __tablename__='user_settings'; __table_args__=(UniqueConstraint('user_id','key'),)
    id: Mapped[str]=mapped_column(String(36),primary_key=True); user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True); key: Mapped[str]=mapped_column(String(80)); enabled: Mapped[bool]=mapped_column(Boolean,default=False); value: Mapped[str]=mapped_column(Text,default=''); updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,onupdate=now)
class ApiKey(Base):
    __tablename__='api_keys'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True)
    name: Mapped[str]=mapped_column(String(80))
    prefix: Mapped[str]=mapped_column(String(16))
    key_hash: Mapped[str]=mapped_column(String(64),unique=True)
    usage_count: Mapped[int]=mapped_column(Integer,default=0)
    last_used_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    revoked_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)
class Webhook(Base):
    __tablename__='webhooks'; id: Mapped[str]=mapped_column(String(36),primary_key=True); user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True); url: Mapped[str]=mapped_column(Text); event: Mapped[str]=mapped_column(String(80),default='scan.completed'); secret: Mapped[str]=mapped_column(String(128),default=''); enabled: Mapped[bool]=mapped_column(Boolean,default=True); created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)
class ActivityEvent(Base):
    __tablename__='activity_events'; id: Mapped[str]=mapped_column(String(36),primary_key=True); user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True); action: Mapped[str]=mapped_column(String(100)); detail: Mapped[str]=mapped_column(Text,default=''); created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,index=True)


class UserSession(Base):
    __tablename__='user_sessions'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True)
    token_hash: Mapped[str]=mapped_column(String(64),unique=True,index=True)
    user_agent: Mapped[str]=mapped_column(String(500),default='')
    ip_hint: Mapped[str]=mapped_column(String(80),default='')
    last_seen_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)
    revoked_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class TwoFactorSecret(Base):
    __tablename__='two_factor_secrets'
    user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),primary_key=True)
    secret: Mapped[str]=mapped_column(String(128))
    enabled: Mapped[bool]=mapped_column(Boolean,default=False)
    recovery_hashes: Mapped[str]=mapped_column(Text,default='[]')
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)

class TeamAuditEvent(Base):
    __tablename__='team_audit_events'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    team_id: Mapped[str]=mapped_column(String(36),ForeignKey('teams.id',ondelete='CASCADE'),index=True)
    actor_user_id: Mapped[str]=mapped_column(String(36),ForeignKey('users.id',ondelete='CASCADE'),index=True)
    action: Mapped[str]=mapped_column(String(100))
    detail: Mapped[str]=mapped_column(Text,default='')
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,index=True)

class WebhookDelivery(Base):
    __tablename__='webhook_deliveries'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    webhook_id: Mapped[str]=mapped_column(String(36),ForeignKey('webhooks.id',ondelete='CASCADE'),index=True)
    event: Mapped[str]=mapped_column(String(80))
    status: Mapped[str]=mapped_column(String(30),default='pending')
    attempts: Mapped[int]=mapped_column(Integer,default=0)
    response_code: Mapped[int|None]=mapped_column(Integer,nullable=True)
    last_error: Mapped[str]=mapped_column(Text,default='')
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now)
