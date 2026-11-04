-- Per-interface automatic DHCPv4 session reset, for ISPs whose BNG stops
-- routing IPv4 after a lease is re-discovered (see daemon/src/blackhole.rs).
ALTER TABLE interface_config ADD COLUMN auto_reset_dhcp BOOLEAN NOT NULL DEFAULT 0;
