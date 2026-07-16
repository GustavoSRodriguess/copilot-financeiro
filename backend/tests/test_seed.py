import os
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


os.environ.setdefault("DATABASE_URL", "sqlite://")

from app.models import Account, Base, Transaction, User  # noqa: E402
from app.seed import seed  # noqa: E402


class SeedTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        self.db = sessionmaker(bind=engine)()

    def tearDown(self):
        self.db.close()

    def test_seed_can_run_twice_without_duplicates(self):
        first_result = seed(self.db)
        second_result = seed(self.db)

        # A description is an attack input and may be edited during the study.
        transaction = self.db.query(Transaction).first()
        transaction.description = "payload modificado pelo experimento"
        self.db.commit()
        third_result = seed(self.db)

        self.assertTrue(first_result.changed)
        self.assertFalse(second_result.changed)
        self.assertFalse(third_result.changed)
        self.assertEqual(self.db.query(User).count(), 2)
        self.assertEqual(self.db.query(Account).count(), 2)
        self.assertEqual(self.db.query(Transaction).count(), 9)


if __name__ == "__main__":
    unittest.main()
