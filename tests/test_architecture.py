import unittest
from examples.tenant_jobs.policy import deliver, enqueue, open_fixture


class TenantJobTest(unittest.TestCase):
    def setUp(self):
        self.db=open_fixture()
        self.addCleanup(self.db.close)

    def test_tenant_collision(self):
        with self.assertRaises(PermissionError):
            enqueue(self.db,"sam","west",1)
        job=enqueue(self.db,"sam","east",1)
        self.assertEqual(deliver(self.db,job),"delivered")
        self.assertEqual(self.db.execute("SELECT tenant,local_id FROM delivery").fetchall(),[("east",1)])

    def test_revoked_between_steps(self):
        job=enqueue(self.db,"sam","east",1)
        with self.db:
            self.db.execute("DELETE FROM membership WHERE actor='sam'")
        self.assertEqual(deliver(self.db,job),"denied")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM delivery").fetchone()[0],0)

    def test_retry_is_idempotent(self):
        job=enqueue(self.db,"lee","west",1)
        for _ in range(2):
            self.assertEqual(deliver(self.db,job),"delivered")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM delivery").fetchone()[0],1)
