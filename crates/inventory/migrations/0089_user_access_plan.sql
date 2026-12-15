ALTER TABLE users ADD COLUMN access_plan TEXT NOT NULL DEFAULT 'vpn'
    CHECK (access_plan IN ('vpn', 'vpn_ai', 'ai'));

-- Also cover imports and writers which do not use the interactive grant path.
CREATE TRIGGER grant_requires_vpn_plan BEFORE INSERT ON grants
WHEN (SELECT access_plan FROM users WHERE id = NEW.user_id) = 'ai'
BEGIN
    SELECT RAISE(ABORT, 'AI-only accounts cannot receive VPN grants');
END;

CREATE TRIGGER grant_move_requires_vpn_plan BEFORE UPDATE OF user_id ON grants
WHEN (SELECT access_plan FROM users WHERE id = NEW.user_id) = 'ai'
BEGIN
    SELECT RAISE(ABORT, 'AI-only accounts cannot receive VPN grants');
END;

CREATE TRIGGER ai_plan_requires_no_grants BEFORE UPDATE OF access_plan ON users
WHEN NEW.access_plan = 'ai' AND EXISTS (SELECT 1 FROM grants WHERE user_id = OLD.id)
BEGIN
    SELECT RAISE(ABORT, 'Revoke VPN grants before switching to AI only');
END;
