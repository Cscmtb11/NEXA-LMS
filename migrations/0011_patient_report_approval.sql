-- Migration 0011: Add 3-Stage Clinical Report Approval Pipeline to patients
ALTER TABLE patients ADD COLUMN report_status TEXT NOT NULL DEFAULT 'PENDING_TECH';
ALTER TABLE patients ADD COLUMN approved_by TEXT DEFAULT '';
ALTER TABLE patients ADD COLUMN approved_at TEXT DEFAULT '';
