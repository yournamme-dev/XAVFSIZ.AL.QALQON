import os, tempfile
_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False); _db.close()
os.environ["DATABASE_URL"] = f"sqlite:///{_db.name}"
from app.db.session import Base, engine
from app.models.scan import ScanRecord  # noqa: F401
from app.models import platform  # noqa: F401
Base.metadata.create_all(bind=engine)
