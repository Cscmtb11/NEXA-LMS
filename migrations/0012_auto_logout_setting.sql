-- Migration 0012: Add configurable inactivity auto-logout timeout to facility_settings
ALTER TABLE facility_settings ADD COLUMN auto_logout_minutes INTEGER NOT NULL DEFAULT 15;
