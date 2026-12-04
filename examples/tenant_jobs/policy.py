"""Executable design example for architecture/tenant-jobs.md. Uses synthetic data."""
import sqlite3


def open_fixture():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE membership (actor TEXT, tenant TEXT, PRIMARY KEY (actor, tenant));
        CREATE TABLE invoice (tenant TEXT, local_id INTEGER, PRIMARY KEY (tenant, local_id));
        CREATE TABLE job (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, tenant TEXT NOT NULL,
                          local_id INTEGER NOT NULL, state TEXT NOT NULL);
        CREATE TABLE delivery (job_id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, local_id INTEGER NOT NULL);
        INSERT INTO membership VALUES ('sam','east'), ('lee','west');
        INSERT INTO invoice VALUES ('east',1), ('west',1);
    """)
    return db


def enqueue(db, actor, tenant, invoice):
    with db:
        row = db.execute("""INSERT INTO job(actor, tenant, local_id, state)
            SELECT m.actor, i.tenant, i.local_id, 'queued' FROM membership m
            JOIN invoice i ON i.tenant=m.tenant
            WHERE m.actor=? AND i.tenant=? AND i.local_id=?
            RETURNING id""",(actor,tenant,invoice)).fetchone()
    if row is None:
        raise PermissionError("Invoice unavailable for this principal")
    return row[0]


def deliver(db, job):
    # Make the policy decision and materialize its effect in one write transaction.
    with db:
        written = db.execute("""INSERT OR IGNORE INTO delivery(job_id, tenant, local_id)
            SELECT j.id, i.tenant, i.local_id FROM job j
            JOIN membership m ON m.actor=j.actor AND m.tenant=j.tenant
            JOIN invoice i ON i.tenant=j.tenant AND i.local_id=j.local_id
            WHERE j.id=? AND j.state='queued'""",(job,)).rowcount
        db.execute("UPDATE job SET state=? WHERE id=? AND state='queued'",
                   ("delivered" if written else "denied",job))
        row=db.execute("SELECT state FROM job WHERE id=?",(job,)).fetchone()
        if row is None:
            raise KeyError("Unknown job")
        return row[0]
