-- Migration 0013: Add gross_fee and discount columns to patients
ALTER TABLE patients ADD COLUMN gross_fee REAL NOT NULL DEFAULT 0;
ALTER TABLE patients ADD COLUMN discount REAL NOT NULL DEFAULT 0;
