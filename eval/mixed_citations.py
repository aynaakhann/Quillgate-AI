"""Run one supported and one contradicted citation through the real local verifier."""

import asyncio
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import agents
from app.storage import User, derive_fernet_key, generate_kdf_salt, get_engine, get_session, init_db

SOURCE = "Public archives keep copies of the records at the local library. Access to these records is free."
REPORT = "The library stores copies of the records [1]. Access to these records costs 60 dollars [1]."


async def fixture_writer(**_kwargs):
    yield REPORT


async def main() -> None:
    with tempfile.TemporaryDirectory(prefix="quillgate-mixed-citations-") as folder:
        db_path = Path(folder) / "fixture.db"
        with patch.dict(os.environ, {"QUILLGATE_DB_PATH": str(db_path)}):
            init_db(db_path)
            try:
                salt = generate_kdf_salt()
                with get_session(db_path) as db:
                    user = User(username="citation_fixture", password_hash="fixture-only", kdf_salt=salt)
                    db.add(user)
                    db.commit()
                    db.refresh(user)
                    user_id = user.id

                results = []
                with patch.object(agents, "stream_llm", fixture_writer):
                    async for event in agents.run_research_pipeline(
                        user_id=user_id,
                        fernet_key=derive_fernet_key("fixture-only", salt),
                        topic="Where are the records stored, and what does access cost?",
                        urls=[],
                        uploaded_sources=[{
                            "title": "Library archives",
                            "origin": "upload",
                            "source_ref": "upload://archive.txt",
                            "text": SOURCE,
                        }],
                        offline_mode=True,
                    ):
                        if event["event"] == "error":
                            raise RuntimeError(event["data"]["message"])
                        if event["event"] == "claim_check":
                            result = event["data"]
                            results.append(result["status"])
                            print(f"{result['status']} | {result['sentence']}", flush=True)

                if results != ["SUPPORTED", "UNSUPPORTED"]:
                    raise SystemExit(f"Expected SUPPORTED, UNSUPPORTED. Got: {', '.join(results)}")
            finally:
                get_engine(db_path).dispose()


if __name__ == "__main__":
    asyncio.run(main())
