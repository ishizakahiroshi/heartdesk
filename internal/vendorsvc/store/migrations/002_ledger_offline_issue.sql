-- heartdesk:migrate foreign_keys=off
-- ============================================================
-- 002_ledger_offline_issue.sql : license_ledger.action に offline_issue を足す
-- ============================================================
-- オフラインのライセンス発行を、通常の発行（issue）と別の種類で台帳に残すため。
-- SQLite は CHECK をその場で変えられないので、表を作り直して行を移す（id・内容はそのまま）。
-- 1 行目の指示で、MigrateUp はこのファイルを外部キーを止めた 1 本の接続で、1 つのトランザクションとして当てる
-- （外部キーの親が無い古い行があっても、作り直しで止まらないため。SQLite の表の作り直しの手順）。
-- 更新の前に vendor.db の控えを取ること。

CREATE TABLE license_ledger_new (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id           TEXT NOT NULL,
    agent_id            TEXT NOT NULL,
    action              TEXT NOT NULL CHECK (action IN ('issue','offline_issue','revoke','rotate-gen')),
    kid                 TEXT,                                    -- ed25519 鍵 ID
    jti                 TEXT,                                    -- JWT JTI（revoke 検索用・オフライン発行で記録）
    key_prefix          TEXT,                                    -- 既存 LedgerEntry.KeyPrefix 互換
    actor               TEXT,                                    -- 操作ユーザー email or "cli"
    reason              TEXT,                                    -- revoke 理由
    vendor_secret_hash  TEXT,                                    -- 当該操作時の vendorSecret SHA-256（鍵ローテ追跡用、将来）
    issued_at           TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

INSERT INTO license_ledger_new
    (id, tenant_id, agent_id, action, kid, jti, key_prefix, actor, reason, vendor_secret_hash, issued_at)
SELECT
    id, tenant_id, agent_id, action, kid, jti, key_prefix, actor, reason, vendor_secret_hash, issued_at
FROM license_ledger;

DROP TABLE license_ledger;
ALTER TABLE license_ledger_new RENAME TO license_ledger;

CREATE INDEX idx_ledger_tenant_time ON license_ledger(tenant_id, issued_at);
CREATE INDEX idx_ledger_jti         ON license_ledger(jti);
CREATE INDEX idx_ledger_action_time ON license_ledger(action, issued_at);
