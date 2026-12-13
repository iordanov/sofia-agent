"""Append-only migration definitions. Apply each within one explicit transaction."""
from hashlib import sha256
from sofia.application.errors import PersistenceError

APP_ID = 0x534F4649
MIGRATIONS = (
('''CREATE TABLE projects(id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID''',
 '''CREATE TABLE policies(project TEXT NOT NULL REFERENCES projects(id), actor TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(project,actor)) WITHOUT ROWID''',
 '''CREATE TABLE tasks(id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), revision INTEGER NOT NULL CHECK(revision>=0), unresolved INTEGER NOT NULL CHECK(unresolved IN(0,1)), body TEXT NOT NULL) WITHOUT ROWID''',
 '''CREATE INDEX tasks_project ON tasks(project,unresolved)''',
 '''CREATE TABLE approvals(id TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id), body TEXT NOT NULL) WITHOUT ROWID''',
 '''CREATE TABLE intents(task TEXT NOT NULL REFERENCES tasks(id), action TEXT NOT NULL UNIQUE, body TEXT NOT NULL, PRIMARY KEY(task,action)) WITHOUT ROWID''',
 '''CREATE TABLE budgets(task TEXT PRIMARY KEY REFERENCES tasks(id), body TEXT NOT NULL) WITHOUT ROWID''',
 '''CREATE TABLE model_requests(id TEXT PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(id), amount INTEGER NOT NULL CHECK(amount>0), dispatched INTEGER NOT NULL DEFAULT 0 CHECK(dispatched IN(0,1)), phase TEXT NOT NULL DEFAULT 'open' CHECK(phase IN('open','settled','unknown'))) WITHOUT ROWID''',
 '''CREATE UNIQUE INDEX one_open_request ON model_requests(task) WHERE phase='open' ''',
 '''CREATE TABLE memory(project TEXT NOT NULL REFERENCES projects(id), revision INTEGER NOT NULL CHECK(revision>0), body TEXT NOT NULL, PRIMARY KEY(project,revision)) WITHOUT ROWID''',
 '''CREATE TABLE audit(seq INTEGER PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(id), body TEXT NOT NULL)''',
 '''CREATE TABLE security_audit(seq INTEGER PRIMARY KEY, body TEXT NOT NULL)'''),
('''CREATE TABLE budget_ledger(seq INTEGER PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(id), request TEXT REFERENCES model_requests(id), before_body TEXT, after_body TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN('initial','reserve','settle','unknown')))''',
 '''CREATE TABLE dispatch_claims(action TEXT PRIMARY KEY REFERENCES intents(action), task TEXT NOT NULL REFERENCES tasks(id), body TEXT NOT NULL) WITHOUT ROWID''',
 '''CREATE TABLE memory_content(project TEXT NOT NULL, revision INTEGER NOT NULL, content BLOB NOT NULL CHECK(length(content) BETWEEN 1 AND 65536), PRIMARY KEY(project,revision), FOREIGN KEY(project,revision) REFERENCES memory(project,revision)) WITHOUT ROWID''',
 '''CREATE TABLE execution_observations(action TEXT PRIMARY KEY REFERENCES dispatch_claims(action), body TEXT NOT NULL) WITHOUT ROWID''',
 '''CREATE TABLE restore_quarantine(id INTEGER PRIMARY KEY CHECK(id=1))''',
 '''CREATE TABLE project_fences(project TEXT PRIMARY KEY REFERENCES projects(id), token INTEGER NOT NULL CHECK(token>0)) WITHOUT ROWID''',
 '''CREATE TABLE recovery_log(seq INTEGER PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(id), kind TEXT NOT NULL CHECK(kind IN('budget_unknown','intent_pending')), revision INTEGER NOT NULL)''',
 # Migration from v1: initial snapshot, not an invented history.
 '''INSERT INTO budget_ledger(task,after_body,kind) SELECT task,body,'initial' FROM budgets'''),
(
 "CREATE TABLE dev_snapshots(project TEXT NOT NULL REFERENCES projects(id), digest TEXT NOT NULL, body BLOB NOT NULL CHECK(length(body)<=6000000), PRIMARY KEY(project,digest)) WITHOUT ROWID",
 "CREATE TABLE dev_heads(project TEXT PRIMARY KEY REFERENCES projects(id), revision INTEGER NOT NULL CHECK(revision>=0), digest TEXT NOT NULL, FOREIGN KEY(project,digest) REFERENCES dev_snapshots(project,digest)) WITHOUT ROWID",
 "CREATE TABLE dev_patches(project TEXT NOT NULL REFERENCES projects(id), digest TEXT NOT NULL, body BLOB NOT NULL CHECK(length(body)<=1500000), PRIMARY KEY(project,digest)) WITHOUT ROWID",
 "CREATE TABLE dev_pins(action TEXT PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(id), project TEXT NOT NULL REFERENCES projects(id), action_digest TEXT NOT NULL, actor TEXT NOT NULL, policy_version INTEGER NOT NULL CHECK(policy_version>0), snapshot TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>=0), FOREIGN KEY(project,snapshot) REFERENCES dev_snapshots(project,digest)) WITHOUT ROWID",
 "CREATE TABLE dev_reports(action TEXT PRIMARY KEY REFERENCES dispatch_claims(action), project TEXT NOT NULL REFERENCES projects(id), digest TEXT NOT NULL, body BLOB NOT NULL CHECK(length(body)<=1000000)) WITHOUT ROWID",
),
("CREATE TABLE integration_binding(id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL CHECK(length(digest)=64))",),
("""CREATE TABLE rpc_claims(uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 2147483647), nonce TEXT NOT NULL CHECK(length(nonce)=32 AND nonce NOT GLOB '*[^0-9a-f]*'), PRIMARY KEY(uid,nonce)) WITHOUT ROWID""",),
("CREATE TABLE fence_sync(project TEXT NOT NULL REFERENCES projects(id), token INTEGER NOT NULL CHECK(token>0), epoch TEXT NOT NULL, worker_uid INTEGER NOT NULL CHECK(worker_uid BETWEEN 1 AND 2147483647), request_id TEXT NOT NULL UNIQUE, ack BLOB CHECK(ack IS NULL OR length(ack)<=4096), PRIMARY KEY(project,token)) WITHOUT ROWID",
 "CREATE TABLE fence_admissions(action TEXT PRIMARY KEY REFERENCES dispatch_claims(action), project TEXT NOT NULL, token INTEGER NOT NULL, job TEXT NOT NULL UNIQUE, receipt BLOB CHECK(receipt IS NULL OR length(receipt)<=4096), FOREIGN KEY(project,token) REFERENCES fence_sync(project,token)) WITHOUT ROWID",),
)

def checksum(statements):
    return sha256('\n'.join(statements).encode()).hexdigest()

def migrate(conn):
    conn.execute('BEGIN IMMEDIATE')
    try:
        version=conn.execute('PRAGMA user_version').fetchone()[0]
        app=conn.execute('PRAGMA application_id').fetchone()[0]
        if version == 0:
            if app != 0 or conn.execute("SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchone():
                raise PersistenceError('Not an empty Sofia database')
            conn.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            conn.execute(f'PRAGMA application_id={APP_ID}')
        elif app != APP_ID or not 1 <= version <= len(MIGRATIONS):
            raise PersistenceError('Unsupported database version')
        expected=[(i,checksum(m)) for i,m in enumerate(MIGRATIONS[:version],1)]
        if conn.execute('SELECT version,checksum FROM schema_migrations ORDER BY version').fetchall()!=expected:
            raise PersistenceError('Migration history mismatch')
        for i, statements in enumerate(MIGRATIONS[version:],version+1):
            for sql in statements: conn.execute(sql)
            conn.execute('INSERT INTO schema_migrations VALUES(?,?)',(i,checksum(statements)))
            conn.execute(f'PRAGMA user_version={i}')
        if conn.execute('PRAGMA foreign_key_check').fetchone(): raise PersistenceError('Foreign key check failed')
        if conn.execute('PRAGMA quick_check').fetchall()!=[('ok',)]: raise PersistenceError('Database integrity check failed')
        conn.commit()
    except BaseException:
        conn.rollback(); raise
